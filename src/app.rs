use crate::cleaner::{
    CleanCandidate, CleanCategory, CleanExecHandle, CleanExecResult, CleanScanHandle,
    start_clean_execute, start_clean_scan,
};
use crate::drives::{DriveInfo, DriveMonitor};
use crate::rules::FolderInsight;
use crate::scanner::{
    FolderChildrenResponse, FolderRowDto, ScanMode, ScanProgress, ScanSummary, ScannerManager,
};
use crate::watcher::{FolderHotspot, LiveWatcher, TimelineEvent, WatcherStats};
use eframe::egui::{
    self, Align, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame,
    IconData, Layout, Margin, RichText, Sense, Stroke, TextEdit, Vec2,
};
use egui_extras::{Column, TableBuilder};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// Minimalist light palette
const BG_CANVAS: Color32 = Color32::from_rgb(247, 248, 250);
const BG_SURFACE: Color32 = Color32::from_rgb(255, 255, 255);
const BG_SUBTLE: Color32 = Color32::from_rgb(243, 244, 246);
const BG_TOOLBAR: Color32 = Color32::from_rgb(252, 252, 253);
const BORDER: Color32 = Color32::from_rgb(229, 231, 235);
const BORDER_LIGHT: Color32 = Color32::from_rgb(240, 241, 244);

const TEXT_PRIMARY: Color32 = Color32::from_rgb(17, 24, 39);
const TEXT_SECONDARY: Color32 = Color32::from_rgb(75, 85, 99);
const TEXT_MUTED: Color32 = Color32::from_rgb(156, 163, 175);

const ACCENT_BLUE: Color32 = Color32::from_rgb(37, 99, 235);
const ACCENT_BLUE_SOFT: Color32 = Color32::from_rgb(239, 246, 255);
const GREEN: Color32 = Color32::from_rgb(16, 185, 129);
const GREEN_TEXT: Color32 = Color32::from_rgb(5, 150, 105);
const GREEN_SOFT: Color32 = Color32::from_rgb(236, 253, 245);
const AMBER: Color32 = Color32::from_rgb(217, 119, 6);
const AMBER_SOFT: Color32 = Color32::from_rgb(255, 251, 235);
const RED: Color32 = Color32::from_rgb(220, 38, 38);
const RED_SOFT: Color32 = Color32::from_rgb(254, 242, 242);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Zh,
}

impl Lang {
    fn is_en(self) -> bool {
        matches!(self, Lang::En)
    }

    fn t<'a>(self, en: &'a str, zh: &'a str) -> &'a str {
        if self.is_en() { en } else { zh }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MainTab {
    Explorer,
    Timeline,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExplorerMode {
    Tree,
    Added24h,
    Added7d,
    NewestFolders,
}

impl ExplorerMode {
    fn as_discover_key(self) -> &'static str {
        match self {
            ExplorerMode::Tree => "tree",
            ExplorerMode::Added24h => "added_24h",
            ExplorerMode::Added7d => "added_7d",
            ExplorerMode::NewestFolders => "newest_folders",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortBy {
    Size,
    Added24h,
    Added7d,
    LatestAdded,
    CreatedAt,
}

impl SortBy {
    fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (SortBy::Size, Lang::En) => "By Size",
            (SortBy::Size, Lang::Zh) => "按占用大小",
            (SortBy::Added24h, Lang::En) => "By Added 24h",
            (SortBy::Added24h, Lang::Zh) => "按24小时新增",
            (SortBy::Added7d, Lang::En) => "By Added 7d",
            (SortBy::Added7d, Lang::Zh) => "按7天新增",
            (SortBy::LatestAdded, Lang::En) => "By Last Added",
            (SortBy::LatestAdded, Lang::Zh) => "按最近添加时间",
            (SortBy::CreatedAt, Lang::En) => "By Created",
            (SortBy::CreatedAt, Lang::Zh) => "按创建时间",
        }
    }

    fn key(self) -> &'static str {
        match self {
            SortBy::Size => "size",
            SortBy::Added24h => "added_24h",
            SortBy::Added7d => "added_7d",
            SortBy::LatestAdded => "latest_added",
            SortBy::CreatedAt => "created_at",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TimelineMode {
    Feed,
    Hotspots,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PickerPurpose {
    ScanFolder,
    CleanFolder,
}

enum CleanerStage {
    Closed,
    Scanning(CleanScanHandle),
    Preview {
        target_root: String,
        items: Vec<CleanCandidate>,
        scanned_entries: u64,
        permanent_delete: bool,
    },
    Executing {
        target_root: String,
        handle: CleanExecHandle,
    },
    Done(CleanExecResult),
}

struct QuickDir {
    label_en: &'static str,
    label_zh: &'static str,
    path: String,
}

pub struct TracerApp {
    lang: Lang,
    drives_monitor: Arc<DriveMonitor>,
    watcher: Arc<LiveWatcher>,
    scanner: Arc<ScannerManager>,

    // Cached snapshots
    drives: Vec<DriveInfo>,
    watcher_stats: WatcherStats,
    scan_progress: ScanProgress,
    summaries: Vec<ScanSummary>,
    timeline: Vec<TimelineEvent>,
    hotspots: Vec<FolderHotspot>,
    last_refresh: Instant,
    was_scanning: bool,

    // UI state
    active_tab: MainTab,
    explorer_mode: ExplorerMode,
    sort_by: SortBy,
    timeline_mode: TimelineMode,
    folder_search: String,
    timeline_drive_filter: String,
    timeline_search: String,
    folder_picker_rx: Option<(PickerPurpose, Receiver<Option<PathBuf>>)>,
    quick_dirs: Vec<QuickDir>,
    cleaner_stage: CleanerStage,

    selected_root: String,
    current_path: String,
    cached_children: Option<FolderChildrenResponse>,
    cached_discover: Vec<FolderRowDto>,
    explorer_error: Option<String>,
    explorer_dirty: bool,

    toast_msg: Option<(String, Instant)>,
}

impl TracerApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        lang: Lang,
        initial_scan: Option<String>,
        initial_clean: Option<String>,
    ) -> Self {
        setup_fonts(&cc.egui_ctx);
        apply_minimalist_theme(&cc.egui_ctx);

        let drives_monitor = Arc::new(DriveMonitor::new());
        let drives = drives_monitor.snapshot();
        let initial_fixed: Vec<String> = drives
            .iter()
            .filter(|d| d.is_fixed)
            .map(|d| d.letter.clone())
            .collect();

        let watcher = Arc::new(LiveWatcher::new(&initial_fixed));
        let scanner = Arc::new(ScannerManager::new());

        if let Some(ref p) = initial_scan {
            let _ = scanner.start_scan(p, ScanMode::Eco);
        }

        let cleaner_stage = match initial_clean {
            Some(ref p) if Path::new(p).is_dir() => CleanerStage::Scanning(start_clean_scan(p)),
            _ => CleanerStage::Closed,
        };

        let watcher_stats = watcher.stats();
        let scan_progress = scanner.progress();
        let summaries = scanner.list_summaries();
        let timeline = watcher.timeline(120);
        let hotspots = watcher.hotspots(40);
        let quick_dirs = detect_quick_dirs();

        Self {
            lang,
            drives_monitor,
            watcher,
            scanner,
            drives,
            watcher_stats,
            scan_progress,
            summaries,
            timeline,
            hotspots,
            last_refresh: Instant::now(),
            was_scanning: initial_scan.is_some(),
            active_tab: MainTab::Explorer,
            explorer_mode: ExplorerMode::Tree,
            sort_by: SortBy::Size,
            timeline_mode: TimelineMode::Feed,
            folder_search: String::new(),
            timeline_drive_filter: "ALL".to_string(),
            timeline_search: String::new(),
            folder_picker_rx: None,
            quick_dirs,
            cleaner_stage,
            selected_root: String::new(),
            current_path: String::new(),
            cached_children: None,
            cached_discover: Vec::new(),
            explorer_error: None,
            explorer_dirty: false,
            toast_msg: None,
        }
    }

    fn show_toast(&mut self, msg: impl Into<String>) {
        self.toast_msg = Some((msg.into(), Instant::now()));
    }

    fn refresh_live_data(&mut self) {
        self.drives = self.drives_monitor.sample();
        self.watcher_stats = self.watcher.stats();
        self.scan_progress = self.scanner.progress();
        self.summaries = self.scanner.list_summaries();
        self.timeline = self.watcher.timeline(120);
        self.hotspots = self.watcher.hotspots(40);
        self.last_refresh = Instant::now();

        let is_running = self.scan_progress.running;
        if self.was_scanning && !is_running && self.scan_progress.finished {
            let target = self.scan_progress.target_path.clone();
            if !target.is_empty() {
                self.selected_root = target.clone();
                self.current_path = target.clone();
                self.explorer_dirty = true;
                let msg = if self.lang.is_en() {
                    format!("Scan finished: {}", short_root_label(&target))
                } else {
                    format!("扫描完成：{}", short_root_label(&target))
                };
                self.show_toast(msg);
            }
        } else if self.selected_root.is_empty() && !self.summaries.is_empty() {
            self.selected_root = self.summaries[0].root_path.clone();
            self.current_path = self.selected_root.clone();
            self.explorer_dirty = true;
        }
        self.was_scanning = is_running;
    }

    fn reload_explorer_cache(&mut self) {
        self.explorer_dirty = false;
        self.explorer_error = None;
        if self.selected_root.is_empty() {
            self.cached_children = None;
            self.cached_discover.clear();
            return;
        }

        let q = if self.folder_search.trim().is_empty() {
            None
        } else {
            Some(self.folder_search.as_str())
        };

        match self.explorer_mode {
            ExplorerMode::Tree => {
                let path = if self.current_path.is_empty() {
                    self.selected_root.as_str()
                } else {
                    self.current_path.as_str()
                };
                match self
                    .scanner
                    .query_children(&self.selected_root, Some(path), self.sort_by.key(), q)
                {
                    Ok(resp) => self.cached_children = Some(resp),
                    Err(e) => {
                        self.cached_children = None;
                        self.explorer_error = Some(e);
                    }
                }
            }
            mode => match self
                .scanner
                .discover(&self.selected_root, mode.as_discover_key(), 120, q)
            {
                Ok(rows) => self.cached_discover = rows,
                Err(e) => {
                    self.cached_discover.clear();
                    self.explorer_error = Some(e);
                }
            },
        }
    }

    fn open_folder_picker(&mut self, ctx: &egui::Context, purpose: PickerPurpose) {
        if self.folder_picker_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.folder_picker_rx = Some((purpose, rx));
        let title = match (purpose, self.lang) {
            (PickerPurpose::ScanFolder, Lang::En) => "Choose a folder to scan",
            (PickerPurpose::ScanFolder, Lang::Zh) => "选择要检查的文件夹",
            (PickerPurpose::CleanFolder, Lang::En) => "Choose a folder to clean cache",
            (PickerPurpose::CleanFolder, Lang::Zh) => "选择要清理缓存的文件夹",
        };
        let ctx_clone = ctx.clone();
        std::thread::Builder::new()
            .name("tracer-folder-picker".to_string())
            .spawn(move || {
                let picked = rfd::FileDialog::new().set_title(title).pick_folder();
                let _ = tx.send(picked);
                ctx_clone.request_repaint();
            })
            .ok();
    }

    fn poll_folder_picker(&mut self) {
        let result = match self.folder_picker_rx.as_ref() {
            Some((purpose, rx)) => match rx.try_recv() {
                Ok(picked) => Some((*purpose, picked)),
                Err(mpsc::TryRecvError::Empty) => None,
                Err(mpsc::TryRecvError::Disconnected) => Some((*purpose, None)),
            },
            None => None,
        };

        if let Some((purpose, picked)) = result {
            self.folder_picker_rx = None;
            if let Some(path_buf) = picked {
                let p = path_buf.to_string_lossy().to_string();
                match purpose {
                    PickerPurpose::ScanFolder => {
                        self.active_tab = MainTab::Explorer;
                        self.trigger_scan(&p);
                    }
                    PickerPurpose::CleanFolder => {
                        self.open_cleaner_for_path(&p);
                    }
                }
            }
        }
    }

    fn open_cleaner_for_path(&mut self, path: &str) {
        if !Path::new(path).is_dir() {
            self.show_toast(self.lang.t("Folder does not exist", "目标文件夹不存在"));
            return;
        }
        self.cleaner_stage = CleanerStage::Scanning(start_clean_scan(path));
    }

    fn poll_cleaner(&mut self) {
        enum Transition {
            None,
            ToPreview {
                target_root: String,
                items: Vec<CleanCandidate>,
                scanned_entries: u64,
            },
            ToDone(CleanExecResult),
        }

        let transition = match &self.cleaner_stage {
            CleanerStage::Scanning(h) => match h.rx.try_recv() {
                Ok(res) => Transition::ToPreview {
                    target_root: res.target_root,
                    items: res.items,
                    scanned_entries: res.scanned_entries,
                },
                Err(_) => Transition::None,
            },
            CleanerStage::Executing { handle, .. } => match handle.rx.try_recv() {
                Ok(res) => Transition::ToDone(res),
                Err(_) => Transition::None,
            },
            _ => Transition::None,
        };

        match transition {
            Transition::None => {}
            Transition::ToPreview {
                target_root,
                items,
                scanned_entries,
            } => {
                self.cleaner_stage = CleanerStage::Preview {
                    target_root,
                    items,
                    scanned_entries,
                    permanent_delete: false,
                };
            }
            Transition::ToDone(res) => {
                let msg = if self.lang.is_en() {
                    format!(
                        "Freed {} ({} items)",
                        fmt_bytes(res.freed_bytes as i64),
                        res.deleted_count
                    )
                } else {
                    format!(
                        "已释放 {}（清理 {} 项）",
                        fmt_bytes(res.freed_bytes as i64),
                        res.deleted_count
                    )
                };
                self.show_toast(msg);
                self.drives = self.drives_monitor.sample();
                self.cleaner_stage = CleanerStage::Done(res);
            }
        }
    }

    fn handle_file_drop(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(file) = dropped.first() {
            if let Some(ref path) = file.path {
                let target = if path.is_dir() {
                    path.clone()
                } else {
                    path.parent()
                        .map(|p| p.to_path_buf())
                        .unwrap_or_else(|| path.clone())
                };
                if target.is_dir() {
                    self.active_tab = MainTab::Explorer;
                    self.trigger_scan(&target.to_string_lossy());
                }
            }
        }
    }

    fn trigger_scan(&mut self, path: &str) {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            self.show_toast(self.lang.t("Please choose a folder", "请选择文件夹"));
            return;
        }
        match self.scanner.start_scan(trimmed, ScanMode::Eco) {
            Ok(prog) => {
                self.scan_progress = prog;
                self.was_scanning = true;
                let msg = if self.lang.is_en() {
                    format!("Scanning {}", short_root_label(trimmed))
                } else {
                    format!("开始扫描 {}", short_root_label(trimmed))
                };
                self.show_toast(msg);
            }
            Err(_) => {
                self.show_toast(self.lang.t(
                    "Unable to start scan (another scan is active or path is invalid)",
                    "无法开始扫描（已有任务进行中或路径无效）",
                ));
            }
        }
    }

    fn open_in_explorer(&mut self, path: &str) {
        if !Path::new(path).exists() {
            self.show_toast(self.lang.t("Folder no longer exists", "目录不存在或已被移动"));
            return;
        }
        if let Err(e) = Command::new("explorer.exe").arg(path).spawn() {
            self.show_toast(format!(
                "{}: {}",
                self.lang.t("Failed to open Explorer", "打开资源管理器失败"),
                e
            ));
        }
    }
}

impl eframe::App for TracerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_folder_picker();
        self.poll_cleaner();
        self.handle_file_drop(ctx);

        let cleaner_busy = matches!(
            self.cleaner_stage,
            CleanerStage::Scanning(_) | CleanerStage::Executing { .. }
        );
        let refresh_interval = if self.scan_progress.running || cleaner_busy {
            Duration::from_millis(200)
        } else {
            Duration::from_millis(1500)
        };

        if self.last_refresh.elapsed() >= refresh_interval {
            self.refresh_live_data();
        }
        if self.explorer_dirty {
            self.reload_explorer_cache();
        }

        if let Some((_, t)) = &self.toast_msg {
            if t.elapsed() >= Duration::from_millis(2400) {
                self.toast_msg = None;
            }
        }

        let lang = self.lang;

        // Top Bar
        egui::TopBottomPanel::top("tracer_topbar")
            .exact_height(52.0)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(BG_SURFACE)
                    .inner_margin(Margin::symmetric(24, 0)),
            )
            .show(ctx, |ui| {
                let panel_rect = ui.max_rect();
                ui.horizontal_centered(|ui| {
                    ui.label(
                        RichText::new("Tracer")
                            .size(16.5)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(10.0);

                    let paused = self.watcher_stats.paused;
                    let watched_count = self.watcher_stats.watched_drives.len();
                    let status_text = if paused {
                        lang.t("Paused", "监听已暂停").to_string()
                    } else if lang.is_en() {
                        let unit = if watched_count == 1 { "drive" } else { "drives" };
                        format!("Monitoring · {} {}", watched_count, unit)
                    } else {
                        format!("监听中 · {} 盘", watched_count)
                    };

                    Frame::new()
                        .fill(BG_SUBTLE)
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::symmetric(10, 4))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                let (rect, _) =
                                    ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                ui.painter().circle_filled(
                                    rect.center(),
                                    3.5,
                                    if paused { TEXT_MUTED } else { GREEN },
                                );
                                ui.label(
                                    RichText::new(status_text).size(12.0).color(TEXT_SECONDARY),
                                );
                            });
                        })
                        .response
                        .on_hover_text(lang.t(
                            "Local native app · No drivers · No network ports · 0 B disk writes",
                            "本地运行 · 无驱动 · 无网络端口 · 零后台写盘",
                        ));

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let btn_text = if paused {
                            lang.t("Resume", "恢复监听")
                        } else {
                            lang.t("Pause", "暂停监听")
                        };
                        if ui.add(minimal_button(btn_text, false)).clicked() {
                            self.watcher.set_paused(!paused);
                            self.watcher_stats = self.watcher.stats();
                            self.show_toast(if !paused {
                                lang.t("Real-time monitoring paused", "已暂停实时监听")
                            } else {
                                lang.t("Real-time monitoring resumed", "已恢复实时监听")
                            });
                        }

                        // Quiet EN / 中文 toggle
                        let lang_btn = if lang.is_en() { "中文" } else { "EN" };
                        if ui
                            .add(ghost_button(lang_btn))
                            .on_hover_text(lang.t("Switch to Chinese", "Switch to English"))
                            .clicked()
                        {
                            self.lang = if lang.is_en() { Lang::Zh } else { Lang::En };
                        }

                        if let Some((msg, _)) = &self.toast_msg {
                            ui.add_space(10.0);
                            Frame::new()
                                .fill(TEXT_PRIMARY)
                                .corner_radius(CornerRadius::same(12))
                                .inner_margin(Margin::symmetric(12, 4))
                                .show(ui, |ui| {
                                    ui.label(RichText::new(msg).size(11.5).color(Color32::WHITE));
                                });
                        }
                    });
                });

                ui.painter().line_segment(
                    [
                        egui::pos2(panel_rect.left() - 24.0, panel_rect.bottom() - 0.5),
                        egui::pos2(panel_rect.right() + 24.0, panel_rect.bottom() - 0.5),
                    ],
                    Stroke::new(1.0_f32, BORDER),
                );
            });

        // Quiet Footer
        egui::TopBottomPanel::bottom("tracer_footer")
            .exact_height(32.0)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(BG_CANVAS)
                    .inner_margin(Margin::symmetric(24, 0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let written = fmt_bytes(self.watcher_stats.disk_bytes_written as i64);
                    let info = if lang.is_en() {
                        format!(
                            "Local native · No drivers · No network ports · {} written · Background low I/O",
                            written
                        )
                    } else {
                        format!(
                            "本地运行 · 无驱动 · 无网络端口 · 写盘 {} · 后台低 I/O",
                            written
                        )
                    };
                    ui.with_layout(Layout::top_down(Align::Center), |ui| {
                        ui.add_space(6.0);
                        ui.label(RichText::new(info).size(11.5).color(TEXT_MUTED));
                    });
                });
            });

        // Main Canvas
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BG_CANVAS)
                    .inner_margin(Margin::symmetric(24, 18)),
            )
            .show(ctx, |ui| {
                self.ui_drives_strip(ui);
                ui.add_space(14.0);

                if self.scan_progress.running {
                    self.ui_scan_bar(ui);
                    ui.add_space(14.0);
                }

                self.ui_main_card(ui);
            });

        // Drag-and-drop overlay
        let is_hovering_files = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if is_hovering_files {
            let screen = ctx.screen_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("drop_overlay"),
            ));
            painter.rect_filled(
                screen,
                CornerRadius::ZERO,
                Color32::from_rgba_unmultiplied(255, 255, 255, 225),
            );
            let box_rect = egui::Rect::from_center_size(screen.center(), Vec2::new(380.0, 110.0));
            painter.rect(
                box_rect,
                CornerRadius::same(14),
                BG_SURFACE,
                Stroke::new(1.5_f32, ACCENT_BLUE),
                egui::StrokeKind::Inside,
            );
            painter.text(
                box_rect.center() - Vec2::new(0.0, 10.0),
                egui::Align2::CENTER_CENTER,
                lang.t("Drop folder to scan", "松开鼠标立即扫描该文件夹"),
                FontId::new(15.0, FontFamily::Proportional),
                TEXT_PRIMARY,
            );
            painter.text(
                box_rect.center() + Vec2::new(0.0, 16.0),
                egui::Align2::CENTER_CENTER,
                lang.t(
                    "Drop any folder or file (scans its parent folder)",
                    "支持拖入任意文件夹或文件（自动扫描其所在目录）",
                ),
                FontId::new(12.0, FontFamily::Proportional),
                TEXT_SECONDARY,
            );
        }

        if !matches!(self.cleaner_stage, CleanerStage::Closed) {
            self.ui_cleaner_modal(ctx);
        }

        ctx.request_repaint_after(if self.scan_progress.running || cleaner_busy {
            Duration::from_millis(150)
        } else {
            Duration::from_millis(1200)
        });
    }
}

impl TracerApp {
    fn ui_drives_strip(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let is_en = lang.is_en();
        let drives_snapshot = self.drives.clone();
        if drives_snapshot.is_empty() {
            return;
        }

        let watched = self.watcher_stats.watched_drives.clone();
        let avail_w = ui.available_width();
        let gap = 14.0;
        let card_w = ((avail_w - gap * 2.0) / 3.0).clamp(270.0, 340.0);

        let mut action_scan: Option<String> = None;
        let mut action_focus: Option<String> = None;
        let mut action_watch: Option<(String, bool)> = None;

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(gap, gap);
            for d in &drives_snapshot {
                let is_watched = watched
                    .iter()
                    .any(|w| w.eq_ignore_ascii_case(&d.letter));
                let is_active = self.selected_root.eq_ignore_ascii_case(&d.letter);
                let has_cache = self
                    .summaries
                    .iter()
                    .any(|s| s.root_path.eq_ignore_ascii_case(&d.letter));

                let border_color = if is_active { TEXT_PRIMARY } else { BORDER };

                Frame::new()
                    .fill(BG_SURFACE)
                    .stroke(Stroke::new(1.0_f32, border_color))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::symmetric(16, 14))
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            ui.set_width(card_w - 32.0);
                            ui.spacing_mut().item_spacing = Vec2::new(6.0, 0.0);

                            // Drive letter + Watch switch
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(&d.name)
                                        .size(17.0)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                                ui.label(
                                    RichText::new(d.display_label(is_en))
                                        .size(12.5)
                                        .color(TEXT_SECONDARY),
                                );

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if draw_minimal_switch(ui, is_watched, is_en).clicked() {
                                        action_watch = Some((d.letter.clone(), !is_watched));
                                    }
                                    ui.label(
                                        RichText::new(lang.t("Watch", "监听"))
                                            .size(11.5)
                                            .color(TEXT_MUTED),
                                    );
                                });
                            });

                            ui.add_space(10.0);

                            let pct = (d.usage_percent as f32 / 100.0).clamp(0.0, 1.0);
                            let bar_color = if d.usage_percent >= 90.0 {
                                RED
                            } else if d.usage_percent >= 78.0 {
                                AMBER
                            } else {
                                TEXT_PRIMARY
                            };
                            draw_progress_bar(ui, pct, 6.0, bar_color);

                            ui.add_space(7.0);

                            // Capacity row
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                ui.label(
                                    RichText::new(fmt_bytes(d.used_bytes as i64))
                                        .size(12.0)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "/ {} ({:.0}%)",
                                        fmt_bytes(d.total_bytes as i64),
                                        d.usage_percent
                                    ))
                                    .size(12.0)
                                    .color(TEXT_SECONDARY),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let free_str = if is_en {
                                        format!("{} free", fmt_bytes(d.free_bytes as i64))
                                    } else {
                                        format!("剩 {}", fmt_bytes(d.free_bytes as i64))
                                    };
                                    ui.label(
                                        RichText::new(free_str).size(12.0).color(TEXT_SECONDARY),
                                    );
                                });
                            });

                            ui.add_space(10.0);
                            draw_hairline(ui, BORDER_LIGHT);
                            ui.add_space(8.0);

                            // Session delta & Scan button
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(lang.t("Session", "本次"))
                                        .size(12.0)
                                        .color(TEXT_MUTED),
                                );
                                let (delta_str, delta_color) =
                                    fmt_delta_styled(d.session_delta_bytes);
                                ui.label(
                                    RichText::new(delta_str)
                                        .size(12.0)
                                        .strong()
                                        .color(delta_color),
                                );

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let scan_btn = ui.add_enabled(
                                        !self.scan_progress.running,
                                        minimal_button(lang.t("Scan", "扫描"), false),
                                    );
                                    if scan_btn.clicked() {
                                        action_scan = Some(d.letter.clone());
                                    }
                                    if has_cache
                                        && ui
                                            .add(ghost_button(lang.t("View", "查看")))
                                            .clicked()
                                    {
                                        action_focus = Some(d.letter.clone());
                                    }
                                });
                            });
                        });
                    });
            }
        });

        if let Some((drive, enable)) = action_watch {
            match self.watcher.set_drive_watched(&drive, enable) {
                Ok(_) => {
                    self.watcher_stats = self.watcher.stats();
                    let msg = match (enable, is_en) {
                        (true, true) => format!("Watching {}", drive),
                        (false, true) => format!("Stopped watching {}", drive),
                        (true, false) => format!("已开启 {} 监听", drive),
                        (false, false) => format!("已关闭 {} 监听", drive),
                    };
                    self.show_toast(msg);
                }
                Err(e) => self.show_toast(e),
            }
        }
        if let Some(drive) = action_scan {
            self.trigger_scan(&drive);
        }
        if let Some(drive) = action_focus {
            self.selected_root = drive.clone();
            self.current_path = drive;
            self.active_tab = MainTab::Explorer;
            self.explorer_dirty = true;
        }
    }

    fn ui_scan_bar(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let p = self.scan_progress.clone();
        Frame::new()
            .fill(BG_SURFACE)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(16, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} {}",
                                    lang.t("Scanning", "正在扫描"),
                                    p.target_path
                                ))
                                .size(12.5)
                                .strong()
                                .color(TEXT_PRIMARY),
                            );
                            let meta_str = if lang.is_en() {
                                format!(
                                    "{} folders · {} files · {} · {:.1}s · Background low I/O",
                                    p.scanned_dirs,
                                    p.scanned_files,
                                    fmt_bytes(p.scanned_bytes as i64),
                                    p.elapsed_ms as f64 / 1000.0
                                )
                            } else {
                                format!(
                                    "目录 {} · 文件 {} · {} · {:.1}s · 后台低 I/O 优先级",
                                    p.scanned_dirs,
                                    p.scanned_files,
                                    fmt_bytes(p.scanned_bytes as i64),
                                    p.elapsed_ms as f64 / 1000.0
                                )
                            };
                            ui.label(RichText::new(meta_str).size(12.0).color(TEXT_SECONDARY));
                        });
                        if !p.current_dir.is_empty() {
                            ui.label(
                                RichText::new(truncate_middle(&p.current_dir, 92))
                                    .size(11.0)
                                    .color(TEXT_MUTED),
                            );
                        }
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let stop = egui::Button::new(
                            RichText::new(lang.t("Stop", "停止")).size(12.0).color(RED),
                        )
                        .fill(RED_SOFT)
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(254, 202, 202)))
                        .corner_radius(CornerRadius::same(8));
                        if ui.add(stop).clicked() {
                            self.scanner.cancel_scan();
                            self.show_toast(lang.t("Stopping scan...", "正在停止扫描"));
                        }
                    });
                });
            });
    }

    fn ui_main_card(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let is_en = lang.is_en();
        let avail_h = ui.available_height().max(320.0);

        Frame::new()
            .fill(BG_SURFACE)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(CornerRadius::same(12))
            .show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.set_min_height(avail_h);
                    ui.spacing_mut().item_spacing.y = 0.0;

                    // Card Header
                    Frame::new()
                        .fill(BG_SURFACE)
                        .inner_margin(Margin::symmetric(18, 12))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                Frame::new()
                                    .fill(BG_SUBTLE)
                                    .corner_radius(CornerRadius::same(9))
                                    .inner_margin(Margin::same(3))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 2.0;
                                            if segment_btn(
                                                ui,
                                                lang.t("Folders", "文件夹占用"),
                                                self.active_tab == MainTab::Explorer,
                                            )
                                            .clicked()
                                            {
                                                self.active_tab = MainTab::Explorer;
                                            }
                                            let tl_label = format!(
                                                "{}  {}",
                                                lang.t("Live Activity", "实时记录"),
                                                self.timeline.len()
                                            );
                                            if segment_btn(
                                                ui,
                                                &tl_label,
                                                self.active_tab == MainTab::Timeline,
                                            )
                                            .clicked()
                                            {
                                                self.active_tab = MainTab::Timeline;
                                            }
                                        });
                                    });

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let picking = self.folder_picker_rx.is_some();
                                    let pick_label = if picking {
                                        lang.t("Choosing...", "选择中...")
                                    } else {
                                        lang.t("Choose Folder", "选择文件夹")
                                    };
                                    let pick_btn = ui
                                        .add_enabled(
                                            !self.scan_progress.running && !picking,
                                            minimal_button(pick_label, true),
                                        )
                                        .on_hover_text(lang.t(
                                            "Open folder picker, or drag & drop any folder into the window",
                                            "打开系统目录选择器，或直接拖拽文件夹到窗口内扫描",
                                        ));
                                    if pick_btn.clicked() {
                                        self.open_folder_picker(ui.ctx(), PickerPurpose::ScanFolder);
                                    }

                                    let clean_btn = ui
                                        .add_enabled(
                                            !picking,
                                            minimal_button(lang.t("Clean Cache", "清理缓存"), false),
                                        )
                                        .on_hover_text(lang.t(
                                            "Scan a folder for cache & temporary files to clean",
                                            "扫描指定目录内的缓存与临时文件",
                                        ));
                                    if clean_btn.clicked() {
                                        let target = if !self.current_path.is_empty()
                                            && Path::new(&self.current_path).is_dir()
                                        {
                                            Some(self.current_path.clone())
                                        } else if !self.selected_root.is_empty()
                                            && Path::new(&self.selected_root).is_dir()
                                        {
                                            Some(self.selected_root.clone())
                                        } else {
                                            None
                                        };
                                        if let Some(dir) = target {
                                            self.open_cleaner_for_path(&dir);
                                        } else {
                                            self.open_folder_picker(
                                                ui.ctx(),
                                                PickerPurpose::CleanFolder,
                                            );
                                        }
                                    }

                                    if !self.quick_dirs.is_empty() {
                                        let mut quick_pick: Option<String> = None;
                                        ui.menu_button(
                                            RichText::new(lang.t("Quick Paths", "常用目录"))
                                                .size(12.0)
                                                .color(TEXT_SECONDARY),
                                            |ui| {
                                                ui.set_min_width(150.0);
                                                for qd in &self.quick_dirs {
                                                    let lbl = if is_en {
                                                        qd.label_en
                                                    } else {
                                                        qd.label_zh
                                                    };
                                                    if ui
                                                        .button(
                                                            RichText::new(lbl)
                                                                .size(12.5)
                                                                .color(TEXT_PRIMARY),
                                                        )
                                                        .on_hover_text(&qd.path)
                                                        .clicked()
                                                    {
                                                        quick_pick = Some(qd.path.clone());
                                                        ui.close_menu();
                                                    }
                                                }
                                            },
                                        );
                                        if let Some(p) = quick_pick {
                                            if !self.scan_progress.running {
                                                self.active_tab = MainTab::Explorer;
                                                self.trigger_scan(&p);
                                            }
                                        }
                                    }
                                });
                            });
                        });

                    draw_hairline(ui, BORDER);

                    match self.active_tab {
                        MainTab::Explorer => self.ui_explorer_body(ui),
                        MainTab::Timeline => self.ui_timeline_body(ui),
                    }
                });
            });
    }

    fn ui_explorer_body(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let is_en = lang.is_en();

        // Toolbar
        Frame::new()
            .fill(BG_TOOLBAR)
            .inner_margin(Margin::symmetric(18, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let selected_label = self
                        .summaries
                        .iter()
                        .find(|s| s.root_path.eq_ignore_ascii_case(&self.selected_root))
                        .map(|s| {
                            format!(
                                "{} ({})",
                                short_root_label(&s.root_path),
                                fmt_bytes(s.total_size_bytes as i64)
                            )
                        })
                        .unwrap_or_else(|| lang.t("No folder scanned", "未扫描目录").to_string());

                    egui::ComboBox::from_id_salt("root_combo")
                        .width(178.0)
                        .selected_text(selected_label)
                        .show_ui(ui, |ui| {
                            let sums = self.summaries.clone();
                            for s in sums {
                                let label = format!(
                                    "{} ({})",
                                    short_root_label(&s.root_path),
                                    fmt_bytes(s.total_size_bytes as i64)
                                );
                                let is_sel =
                                    self.selected_root.eq_ignore_ascii_case(&s.root_path);
                                if ui.selectable_label(is_sel, label).clicked() {
                                    self.selected_root = s.root_path.clone();
                                    self.current_path = s.root_path;
                                    self.explorer_dirty = true;
                                }
                            }
                        });

                    ui.add_space(6.0);

                    for (mode, label_en, label_zh) in [
                        (ExplorerMode::Tree, "Browse", "目录浏览"),
                        (ExplorerMode::Added24h, "Added 24h", "24小时新增"),
                        (ExplorerMode::Added7d, "Added 7d", "7天新增"),
                        (ExplorerMode::NewestFolders, "Newest", "最新创建"),
                    ] {
                        if pill_button(
                            ui,
                            lang.t(label_en, label_zh),
                            self.explorer_mode == mode,
                        )
                        .clicked()
                        {
                            self.explorer_mode = mode;
                            self.explorer_dirty = true;
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let search_resp = ui.add(
                            TextEdit::singleline(&mut self.folder_search)
                                .desired_width(150.0)
                                .hint_text(lang.t("Filter folders...", "筛选文件夹..."))
                                .margin(Margin::symmetric(8, 5)),
                        );
                        if search_resp.changed() {
                            self.explorer_dirty = true;
                        }

                        if self.explorer_mode == ExplorerMode::Tree {
                            egui::ComboBox::from_id_salt("sort_combo")
                                .width(118.0)
                                .selected_text(self.sort_by.label(lang))
                                .show_ui(ui, |ui| {
                                    for opt in [
                                        SortBy::Size,
                                        SortBy::Added24h,
                                        SortBy::Added7d,
                                        SortBy::LatestAdded,
                                        SortBy::CreatedAt,
                                    ] {
                                        if ui
                                            .selectable_label(self.sort_by == opt, opt.label(lang))
                                            .clicked()
                                        {
                                            self.sort_by = opt;
                                            self.explorer_dirty = true;
                                        }
                                    }
                                });
                        }
                    });
                });
            });

        draw_hairline(ui, BORDER_LIGHT);

        // Summary line
        if let Some(summary) = self
            .summaries
            .iter()
            .find(|s| s.root_path.eq_ignore_ascii_case(&self.selected_root))
            .cloned()
        {
            Frame::new()
                .fill(BG_SURFACE)
                .inner_margin(Margin::symmetric(18, 8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 16.0;
                        stat_inline(
                            ui,
                            lang.t("Total", "总占用"),
                            &fmt_bytes(summary.total_size_bytes as i64),
                            TEXT_PRIMARY,
                        );
                        stat_inline(
                            ui,
                            lang.t("24h added", "24小时新增"),
                            &fmt_bytes(summary.added_24h_bytes as i64),
                            if summary.added_24h_bytes > 0 {
                                RED
                            } else {
                                TEXT_PRIMARY
                            },
                        );
                        stat_inline(
                            ui,
                            lang.t("7d added", "7天新增"),
                            &fmt_bytes(summary.added_7d_bytes as i64),
                            TEXT_PRIMARY,
                        );
                        let count_str = if is_en {
                            format!(
                                "{} folders · {} files",
                                summary.total_dirs, summary.total_files
                            )
                        } else {
                            format!(
                                "{} 个文件夹 · {} 个文件",
                                summary.total_dirs, summary.total_files
                            )
                        };
                        ui.label(RichText::new(count_str).size(12.0).color(TEXT_SECONDARY));

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let dur_str = if is_en {
                                format!("{:.2}s", summary.duration_ms as f64 / 1000.0)
                            } else {
                                format!("耗时 {:.2}s", summary.duration_ms as f64 / 1000.0)
                            };
                            ui.label(RichText::new(dur_str).size(11.5).color(TEXT_MUTED));
                        });
                    });
                });
            draw_hairline(ui, BORDER_LIGHT);
        }

        // Breadcrumbs
        let mut jump_to: Option<String> = None;
        if self.explorer_mode == ExplorerMode::Tree {
            if let Some(ref data) = self.cached_children {
                Frame::new()
                    .fill(BG_SURFACE)
                    .inner_margin(Margin::symmetric(18, 7))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let last_idx = data.breadcrumbs.len().saturating_sub(1);
                            for (idx, b) in data.breadcrumbs.iter().enumerate() {
                                if idx > 0 {
                                    ui.label(RichText::new("/").size(12.0).color(TEXT_MUTED));
                                }
                                let is_last = idx == last_idx;
                                let txt = if is_last {
                                    RichText::new(&b.name)
                                        .size(12.0)
                                        .strong()
                                        .color(TEXT_PRIMARY)
                                } else {
                                    RichText::new(&b.name).size(12.0).color(TEXT_SECONDARY)
                                };
                                if ui.add(egui::Button::new(txt).frame(false)).clicked() {
                                    jump_to = Some(b.path.clone());
                                }
                            }
                            if data.current_info.direct_size_bytes > 0 {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "{} {}",
                                            lang.t("Direct files", "当前直属文件"),
                                            fmt_bytes(data.current_info.direct_size_bytes as i64)
                                        ))
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                    );
                                });
                            }
                        });
                    });
                draw_hairline(ui, BORDER_LIGHT);
            }
        }

        if let Some(path) = jump_to {
            self.current_path = path;
            self.explorer_dirty = true;
            return;
        }

        if self.selected_root.is_empty() {
            empty_view(
                ui,
                lang.t(
                    "Click \"Scan\" on any drive or \"Choose Folder\"",
                    "点击磁盘「扫描」或右上角「选择文件夹」",
                ),
                lang.t(
                    "Or drag & drop any folder here. Scans run at background low I/O priority.",
                    "也可直接拖入任意文件夹，后台低 I/O 扫描。",
                ),
            );
            return;
        }

        if let Some(ref err) = self.explorer_error {
            empty_view(
                ui,
                err,
                lang.t(
                    "Click Scan on the drive card to refresh.",
                    "请点击上方磁盘的扫描按钮重新获取目录结构。",
                ),
            );
            return;
        }

        let is_tree = self.explorer_mode == ExplorerMode::Tree;
        let rows: Vec<FolderRowDto> = if is_tree {
            self.cached_children
                .as_ref()
                .map(|c| c.children.clone())
                .unwrap_or_default()
        } else {
            self.cached_discover.clone()
        };

        if rows.is_empty() {
            empty_view(
                ui,
                lang.t("No matching folders", "当前条件下没有匹配的文件夹"),
                lang.t(
                    "Try clearing the filter or navigating up.",
                    "可切换筛选条件或返回上一级目录。",
                ),
            );
            return;
        }

        let mut drill_path: Option<String> = None;
        let mut open_path: Option<String> = None;
        let mut clean_path: Option<String> = None;
        let now_unix = now_unix_ts();

        Frame::new()
            .fill(BG_SURFACE)
            .inner_margin(Margin::symmetric(14, 4))
            .show(ui, |ui| {
                let table_h = ui.available_height().max(220.0);
                let action_col_w = if is_en { 142.0 } else { 126.0 };
                TableBuilder::new(ui)
                    .striped(false)
                    .resizable(false)
                    .min_scrolled_height(table_h)
                    .max_scroll_height(table_h)
                    .cell_layout(Layout::left_to_right(Align::Center))
                    .column(Column::remainder().at_least(230.0))
                    .column(Column::exact(142.0))
                    .column(Column::exact(115.0))
                    .column(Column::exact(145.0))
                    .column(Column::exact(action_col_w))
                    .header(32.0, |mut header| {
                        let titles = if is_en {
                            ["Folder", "Size", "Recent", "Added Time", "Actions"]
                        } else {
                            ["文件夹", "占用大小", "近期新增", "添加时间", "操作"]
                        };
                        for title in titles {
                            header.col(|ui| {
                                ui.label(RichText::new(title).size(11.5).color(TEXT_MUTED));
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(48.0, rows.len(), |mut row| {
                            let r = &rows[row.index()];

                            row.col(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    ui.horizontal(|ui| {
                                        let name_btn = egui::Button::new(
                                            RichText::new(&r.name)
                                                .size(13.0)
                                                .strong()
                                                .color(TEXT_PRIMARY),
                                        )
                                        .frame(false);
                                        if ui.add(name_btn).clicked() {
                                            drill_path = Some(r.path.clone());
                                        }
                                        if let Some(ref ins) = r.insight {
                                            draw_insight_tag(ui, ins, is_en);
                                        }
                                    });
                                    ui.label(
                                        RichText::new(truncate_middle(&r.path, 60))
                                            .size(11.0)
                                            .color(TEXT_MUTED),
                                    )
                                    .on_hover_text(&r.path);
                                });
                            });

                            row.col(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 4.0;
                                    ui.set_width(125.0);
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(fmt_bytes(r.total_size_bytes as i64))
                                                .size(12.5)
                                                .strong()
                                                .color(TEXT_PRIMARY),
                                        );
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            ui.label(
                                                RichText::new(format!("{:.1}%", r.share_percent))
                                                    .size(11.0)
                                                    .color(TEXT_MUTED),
                                            );
                                        });
                                    });
                                    draw_progress_bar(
                                        ui,
                                        (r.share_percent as f32 / 100.0).clamp(0.0, 1.0),
                                        3.0,
                                        Color32::from_rgb(55, 65, 81),
                                    );
                                });
                            });

                            row.col(|ui| {
                                let add24 = if is_tree {
                                    r.added_24h_bytes
                                } else if r.direct_added_24h_bytes > 0 {
                                    r.direct_added_24h_bytes
                                } else {
                                    r.added_24h_bytes
                                };
                                let add7 = if is_tree {
                                    r.added_7d_bytes
                                } else if r.direct_added_7d_bytes > 0 {
                                    r.direct_added_7d_bytes
                                } else {
                                    r.added_7d_bytes
                                };

                                if add24 > 0 {
                                    draw_badge(
                                        ui,
                                        &format!("24h +{}", fmt_bytes(add24 as i64)),
                                        RED_SOFT,
                                        RED,
                                    );
                                } else if add7 > 0 {
                                    let lbl = if is_en {
                                        format!("7d +{}", fmt_bytes(add7 as i64))
                                    } else {
                                        format!("7天 +{}", fmt_bytes(add7 as i64))
                                    };
                                    draw_badge(ui, &lbl, ACCENT_BLUE_SOFT, ACCENT_BLUE);
                                } else {
                                    ui.label(RichText::new("—").size(12.0).color(TEXT_MUTED));
                                }
                            });

                            row.col(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 1.0;
                                    ui.label(
                                        RichText::new(short_datetime(&r.created_at))
                                            .size(12.0)
                                            .color(TEXT_PRIMARY),
                                    );
                                    let sub = if r.latest_added_ts > 0
                                        && r.latest_added_ts != r.created_ts
                                    {
                                        format!(
                                            "{} {}",
                                            lang.t("Added", "最近添加"),
                                            fmt_rel(now_unix, r.latest_added_ts, is_en)
                                        )
                                    } else {
                                        format!(
                                            "{} {}",
                                            lang.t("Created", "创建于"),
                                            fmt_rel(now_unix, r.created_ts, is_en)
                                        )
                                    };
                                    ui.label(RichText::new(sub).size(11.0).color(TEXT_MUTED));
                                });
                            });

                            row.col(|ui| {
                                ui.spacing_mut().item_spacing.x = 2.0;
                                if ui.add(ghost_button(lang.t("Open", "打开"))).clicked() {
                                    open_path = Some(r.path.clone());
                                }
                                if ui
                                    .add(ghost_button(lang.t("Clean Cache", "清理缓存")))
                                    .on_hover_text(lang.t(
                                        "Scan & clean cache files inside this folder",
                                        "清理此目录内的缓存与临时文件",
                                    ))
                                    .clicked()
                                {
                                    clean_path = Some(r.path.clone());
                                }
                            });
                        });
                    });
            });

        if let Some(p) = drill_path {
            self.explorer_mode = ExplorerMode::Tree;
            self.current_path = p;
            self.explorer_dirty = true;
        }
        if let Some(p) = open_path {
            self.open_in_explorer(&p);
        }
        if let Some(p) = clean_path {
            self.open_cleaner_for_path(&p);
        }
    }

    fn ui_timeline_body(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let is_en = lang.is_en();

        Frame::new()
            .fill(BG_TOOLBAR)
            .inner_margin(Margin::symmetric(18, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if pill_button(
                        ui,
                        lang.t("Live Feed", "实时流水"),
                        self.timeline_mode == TimelineMode::Feed,
                    )
                    .clicked()
                    {
                        self.timeline_mode = TimelineMode::Feed;
                    }
                    if pill_button(
                        ui,
                        lang.t("Top Growth", "增量排行"),
                        self.timeline_mode == TimelineMode::Hotspots,
                    )
                    .clicked()
                    {
                        self.timeline_mode = TimelineMode::Hotspots;
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(ghost_button(lang.t("Clear", "清空"))).clicked() {
                            self.watcher.clear_history();
                            self.timeline.clear();
                            self.hotspots.clear();
                            self.show_toast(lang.t("Activity cleared", "已清空实时记录"));
                        }
                        ui.add(
                            TextEdit::singleline(&mut self.timeline_search)
                                .desired_width(155.0)
                                .hint_text(lang.t("Filter paths...", "筛选路径..."))
                                .margin(Margin::symmetric(8, 5)),
                        );
                        let all_label = lang.t("All Drives", "全部盘符");
                        let cur_label = if self.timeline_drive_filter == "ALL" {
                            all_label.to_string()
                        } else {
                            self.timeline_drive_filter.clone()
                        };
                        egui::ComboBox::from_id_salt("tl_drive_combo")
                            .width(102.0)
                            .selected_text(cur_label)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.timeline_drive_filter,
                                    "ALL".to_string(),
                                    all_label,
                                );
                                for d in &self.drives {
                                    ui.selectable_value(
                                        &mut self.timeline_drive_filter,
                                        d.name.clone(),
                                        format!("{} {}", d.name, d.display_label(is_en)),
                                    );
                                }
                            });
                    });
                });
            });

        draw_hairline(ui, BORDER_LIGHT);

        let df = self.timeline_drive_filter.clone();
        let q = self.timeline_search.trim().to_lowercase();
        let mut open_path: Option<String> = None;

        match self.timeline_mode {
            TimelineMode::Feed => {
                let items: Vec<TimelineEvent> = self
                    .timeline
                    .iter()
                    .filter(|e| {
                        (df == "ALL" || e.drive.eq_ignore_ascii_case(&df))
                            && (q.is_empty()
                                || e.folder_path.to_lowercase().contains(&q)
                                || e.sample_name.to_lowercase().contains(&q))
                    })
                    .cloned()
                    .collect();

                if items.is_empty() {
                    empty_view(
                        ui,
                        lang.t("No write activity yet", "暂无写入记录"),
                        lang.t(
                            "Events appear only when apps create or write files. Zero disk reads while idle.",
                            "仅在有软件真实新建或写入文件时记录，空闲时零磁盘读取。",
                        ),
                    );
                    return;
                }

                Frame::new()
                    .fill(BG_SURFACE)
                    .inner_margin(Margin::symmetric(14, 4))
                    .show(ui, |ui| {
                        let h = ui.available_height().max(240.0);
                        TableBuilder::new(ui)
                            .min_scrolled_height(h)
                            .max_scroll_height(h)
                            .cell_layout(Layout::left_to_right(Align::Center))
                            .column(Column::exact(68.0))
                            .column(Column::exact(46.0))
                            .column(Column::remainder().at_least(280.0))
                            .column(Column::exact(105.0))
                            .column(Column::exact(64.0))
                            .body(|body| {
                                body.rows(46.0, items.len(), |mut row| {
                                    let e = &items[row.index()];
                                    row.col(|ui| {
                                        ui.label(
                                            RichText::new(&e.time_short)
                                                .size(12.0)
                                                .color(TEXT_MUTED),
                                        );
                                    });
                                    row.col(|ui| {
                                        draw_badge(ui, &e.drive, BG_SUBTLE, TEXT_SECONDARY);
                                    });
                                    row.col(|ui| {
                                        ui.vertical(|ui| {
                                            ui.spacing_mut().item_spacing.y = 2.0;
                                            ui.label(
                                                RichText::new(truncate_middle(&e.folder_path, 72))
                                                    .size(12.0)
                                                    .color(TEXT_PRIMARY),
                                            )
                                            .on_hover_text(&e.folder_path);
                                            ui.horizontal(|ui| {
                                                let act_str = e.action.display(is_en);
                                                let sub = if e.sample_name.is_empty() {
                                                    act_str.to_string()
                                                } else {
                                                    format!("{} · {}", act_str, e.sample_name)
                                                };
                                                ui.label(
                                                    RichText::new(truncate_middle(&sub, 56))
                                                        .size(11.0)
                                                        .color(TEXT_MUTED),
                                                );
                                                if let Some(ref ins) = e.insight {
                                                    draw_insight_tag(ui, ins, is_en);
                                                }
                                            });
                                        });
                                    });
                                    row.col(|ui| {
                                        let (txt, col) = if e.delta_bytes != 0 {
                                            fmt_delta_styled(e.delta_bytes)
                                        } else {
                                            (e.action.display(is_en).to_string(), TEXT_MUTED)
                                        };
                                        ui.label(RichText::new(txt).size(12.0).strong().color(col));
                                    });
                                    row.col(|ui| {
                                        if ui.add(ghost_button(lang.t("Open", "打开"))).clicked() {
                                            open_path = Some(e.folder_path.clone());
                                        }
                                    });
                                });
                            });
                    });
            }
            TimelineMode::Hotspots => {
                let items: Vec<FolderHotspot> = self
                    .hotspots
                    .iter()
                    .filter(|h| {
                        (df == "ALL" || h.drive.eq_ignore_ascii_case(&df))
                            && (q.is_empty()
                                || h.folder_path.to_lowercase().contains(&q)
                                || h.last_sample.to_lowercase().contains(&q))
                    })
                    .cloned()
                    .collect();

                if items.is_empty() {
                    empty_view(
                        ui,
                        lang.t("No growth recorded yet", "暂无增长记录"),
                        lang.t(
                            "Folders receiving new data during this session will be ranked here.",
                            "运行期间出现持续写入或大体积新增的文件夹会自动排在这里。",
                        ),
                    );
                    return;
                }

                Frame::new()
                    .fill(BG_SURFACE)
                    .inner_margin(Margin::symmetric(14, 4))
                    .show(ui, |ui| {
                        let h = ui.available_height().max(240.0);
                        TableBuilder::new(ui)
                            .min_scrolled_height(h)
                            .max_scroll_height(h)
                            .cell_layout(Layout::left_to_right(Align::Center))
                            .column(Column::exact(68.0))
                            .column(Column::exact(46.0))
                            .column(Column::remainder().at_least(280.0))
                            .column(Column::exact(105.0))
                            .column(Column::exact(64.0))
                            .body(|body| {
                                body.rows(46.0, items.len(), |mut row| {
                                    let item = &items[row.index()];
                                    let last_t = item
                                        .last_event_at
                                        .get(11..)
                                        .unwrap_or(&item.last_event_at);
                                    let first_t = item
                                        .first_seen_at
                                        .get(11..)
                                        .unwrap_or(&item.first_seen_at);
                                    row.col(|ui| {
                                        ui.label(
                                            RichText::new(last_t).size(12.0).color(TEXT_MUTED),
                                        );
                                    });
                                    row.col(|ui| {
                                        draw_badge(ui, &item.drive, BG_SUBTLE, TEXT_SECONDARY);
                                    });
                                    row.col(|ui| {
                                        ui.vertical(|ui| {
                                            ui.spacing_mut().item_spacing.y = 2.0;
                                            ui.label(
                                                RichText::new(truncate_middle(
                                                    &item.folder_path,
                                                    72,
                                                ))
                                                .size(12.0)
                                                .color(TEXT_PRIMARY),
                                            )
                                            .on_hover_text(&item.folder_path);
                                            ui.horizontal(|ui| {
                                                let meta = if is_en {
                                                    format!(
                                                        "First {} · {} writes",
                                                        first_t, item.event_count
                                                    )
                                                } else {
                                                    format!(
                                                        "首次 {} · {} 次写入",
                                                        first_t, item.event_count
                                                    )
                                                };
                                                ui.label(
                                                    RichText::new(meta)
                                                        .size(11.0)
                                                        .color(TEXT_MUTED),
                                                );
                                                if let Some(ref ins) = item.insight {
                                                    draw_insight_tag(ui, ins, is_en);
                                                }
                                            });
                                        });
                                    });
                                    row.col(|ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "+{}",
                                                fmt_bytes(item.added_bytes as i64)
                                            ))
                                            .size(12.0)
                                            .strong()
                                            .color(RED),
                                        );
                                    });
                                    row.col(|ui| {
                                        if ui.add(ghost_button(lang.t("Open", "打开"))).clicked() {
                                            open_path = Some(item.folder_path.clone());
                                        }
                                    });
                                });
                            });
                    });
            }
        }

        if let Some(p) = open_path {
            self.open_in_explorer(&p);
        }
    }

    fn ui_cleaner_modal(&mut self, ctx: &egui::Context) {
        let lang = self.lang;
        let is_en = lang.is_en();

        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("cleaner_backdrop"))
            .order(egui::Order::Middle)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click());
                ui.painter().rect_filled(
                    rect,
                    CornerRadius::ZERO,
                    Color32::from_rgba_unmultiplied(17, 24, 39, 90),
                );
            });

        let mut close_requested = false;
        let mut change_folder_requested = false;
        let mut execute_payload: Option<(String, Vec<CleanCandidate>, bool)> = None;
        let mut open_path: Option<String> = None;
        let mut rescan_after_clean: Option<String> = None;

        egui::Window::new("cleaner_modal_win")
            .title_bar(false)
            .resizable(false)
            .collapsible(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(780.0, 520.0))
            .order(egui::Order::Foreground)
            .frame(
                Frame::new()
                    .fill(BG_SURFACE)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .corner_radius(CornerRadius::same(14))
                    .shadow(egui::Shadow {
                        offset: [0, 8],
                        blur: 24,
                        spread: 0,
                        color: Color32::from_rgba_unmultiplied(17, 24, 39, 32),
                    }),
            )
            .show(ctx, |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;

                    let target_display = match &self.cleaner_stage {
                        CleanerStage::Scanning(h) => h.target_root.clone(),
                        CleanerStage::Preview { target_root, .. } => target_root.clone(),
                        CleanerStage::Executing { target_root, .. } => target_root.clone(),
                        CleanerStage::Done(r) => r.target_root.clone(),
                        CleanerStage::Closed => String::new(),
                    };
                    let can_close = !matches!(self.cleaner_stage, CleanerStage::Executing { .. });

                    // Modal Header
                    Frame::new()
                        .fill(BG_SURFACE)
                        .inner_margin(Margin::symmetric(20, 14))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    ui.label(
                                        RichText::new(lang.t("Clean Cache", "清理缓存"))
                                            .size(15.0)
                                            .strong()
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "{} {}",
                                            lang.t("Folder:", "范围："),
                                            truncate_middle(&target_display, 72)
                                        ))
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                    )
                                    .on_hover_text(&target_display);
                                });

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui
                                        .add_enabled(can_close, ghost_button(lang.t("Close", "关闭")))
                                        .clicked()
                                    {
                                        close_requested = true;
                                    }
                                    if can_close
                                        && ui
                                            .add(minimal_button(
                                                lang.t("Change Folder", "更换文件夹"),
                                                false,
                                            ))
                                            .clicked()
                                    {
                                        change_folder_requested = true;
                                    }
                                });
                            });
                        });

                    draw_hairline(ui, BORDER);

                    match &mut self.cleaner_stage {
                        CleanerStage::Scanning(h) => {
                            ui.vertical_centered(|ui| {
                                ui.add_space(130.0);
                                ui.label(
                                    RichText::new(lang.t("Scanning...", "正在扫描..."))
                                        .size(14.5)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                                ui.add_space(10.0);
                                let prog = if is_en {
                                    format!(
                                        "Checked {} entries · Found {} items (~{}) · Background low I/O",
                                        h.scanned_entries.load(Ordering::Relaxed),
                                        h.found_items.load(Ordering::Relaxed),
                                        fmt_bytes(h.found_bytes.load(Ordering::Relaxed) as i64)
                                    )
                                } else {
                                    format!(
                                        "已检查 {} 项 · 发现可清理 {} 项（约 {}）· 后台低 I/O 模式",
                                        h.scanned_entries.load(Ordering::Relaxed),
                                        h.found_items.load(Ordering::Relaxed),
                                        fmt_bytes(h.found_bytes.load(Ordering::Relaxed) as i64)
                                    )
                                };
                                ui.label(RichText::new(prog).size(12.5).color(TEXT_SECONDARY));
                                ui.add_space(20.0);
                                if ui
                                    .add(minimal_button(lang.t("Cancel", "取消扫描"), false))
                                    .clicked()
                                {
                                    h.cancel.store(true, Ordering::Relaxed);
                                    close_requested = true;
                                }
                            });
                        }
                        CleanerStage::Preview {
                            target_root,
                            items,
                            scanned_entries,
                            permanent_delete,
                        } => {
                            let selected_count = items.iter().filter(|i| i.selected).count();
                            let selected_bytes: u64 = items
                                .iter()
                                .filter(|i| i.selected)
                                .map(|i| i.size_bytes)
                                .sum();

                            Frame::new()
                                .fill(BG_TOOLBAR)
                                .inner_margin(Margin::symmetric(20, 10))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let prefix = if is_en {
                                            format!(
                                                "Checked {}, found {} · Selected {} (",
                                                scanned_entries,
                                                items.len(),
                                                selected_count
                                            )
                                        } else {
                                            format!(
                                                "共检查 {} 项，发现 {} 项可清理 · 已选 {} 项（",
                                                scanned_entries,
                                                items.len(),
                                                selected_count
                                            )
                                        };
                                        ui.label(
                                            RichText::new(prefix).size(12.0).color(TEXT_SECONDARY),
                                        );
                                        ui.label(
                                            RichText::new(fmt_bytes(selected_bytes as i64))
                                                .size(12.0)
                                                .strong()
                                                .color(if selected_bytes > 0 {
                                                    ACCENT_BLUE
                                                } else {
                                                    TEXT_PRIMARY
                                                }),
                                        );
                                        ui.label(
                                            RichText::new(lang.t(")", "）"))
                                                .size(12.0)
                                                .color(TEXT_SECONDARY),
                                        );

                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if ui
                                                .add(ghost_button(lang.t("None", "取消全选")))
                                                .clicked()
                                            {
                                                for it in items.iter_mut() {
                                                    it.selected = false;
                                                }
                                            }
                                            if ui
                                                .add(ghost_button(lang.t("All", "全选")))
                                                .clicked()
                                            {
                                                for it in items.iter_mut() {
                                                    it.selected = true;
                                                }
                                            }
                                            if ui
                                                .add(ghost_button(lang.t("Cache Only", "仅选缓存")))
                                                .clicked()
                                            {
                                                for it in items.iter_mut() {
                                                    it.selected = it.category.default_selected();
                                                }
                                            }
                                        });
                                    });
                                });

                            draw_hairline(ui, BORDER_LIGHT);

                            if items.is_empty() {
                                ui.vertical_centered(|ui| {
                                    ui.add_space(115.0);
                                    ui.label(
                                        RichText::new(lang.t(
                                            "No cache or temporary files found",
                                            "该目录很干净，未发现非必要缓存或临时文件",
                                        ))
                                        .size(14.5)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                    );
                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new(lang.t(
                                            "Tracer only lists known cache folders, temp/log files, and rebuildable build outputs.",
                                            "Tracer 仅识别明确缓存目录、临时/日志残余和可重建产物。",
                                        ))
                                        .size(12.0)
                                        .color(TEXT_MUTED),
                                    );
                                    ui.add_space(115.0);
                                });
                            } else {
                                Frame::new()
                                    .fill(BG_SURFACE)
                                    .inner_margin(Margin::symmetric(16, 4))
                                    .show(ui, |ui| {
                                        let list_h = 328.0;
                                        TableBuilder::new(ui)
                                            .min_scrolled_height(list_h)
                                            .max_scroll_height(list_h)
                                            .cell_layout(Layout::left_to_right(Align::Center))
                                            .column(Column::exact(28.0))
                                            .column(Column::remainder().at_least(300.0))
                                            .column(Column::exact(96.0))
                                            .column(Column::exact(94.0))
                                            .column(Column::exact(54.0))
                                            .body(|body| {
                                                body.rows(44.0, items.len(), |mut row| {
                                                    let it = &mut items[row.index()];
                                                    row.col(|ui| {
                                                        ui.checkbox(&mut it.selected, "");
                                                    });
                                                    row.col(|ui| {
                                                        ui.vertical(|ui| {
                                                            ui.spacing_mut().item_spacing.y = 1.0;
                                                            ui.horizontal(|ui| {
                                                                ui.label(
                                                                    RichText::new(&it.name)
                                                                        .size(12.5)
                                                                        .strong()
                                                                        .color(TEXT_PRIMARY),
                                                                );
                                                                ui.label(
                                                                    RichText::new(
                                                                        it.display_reason(is_en),
                                                                    )
                                                                    .size(11.0)
                                                                    .color(TEXT_MUTED),
                                                                );
                                                            });
                                                            ui.label(
                                                                RichText::new(truncate_middle(
                                                                    &it.rel_path,
                                                                    68,
                                                                ))
                                                                .size(11.0)
                                                                .color(TEXT_MUTED),
                                                            )
                                                            .on_hover_text(&it.path);
                                                        });
                                                    });
                                                    row.col(|ui| {
                                                        let (bg, fg) = match it.category {
                                                            CleanCategory::BuildArtifact => {
                                                                (AMBER_SOFT, AMBER)
                                                            }
                                                            _ => (GREEN_SOFT, GREEN_TEXT),
                                                        };
                                                        draw_badge(
                                                            ui,
                                                            it.category.display_label(is_en),
                                                            bg,
                                                            fg,
                                                        );
                                                    });
                                                    row.col(|ui| {
                                                        ui.label(
                                                            RichText::new(fmt_bytes(
                                                                it.size_bytes as i64,
                                                            ))
                                                            .size(12.0)
                                                            .strong()
                                                            .color(TEXT_PRIMARY),
                                                        );
                                                    });
                                                    row.col(|ui| {
                                                        if ui
                                                            .add(ghost_button(
                                                                lang.t("Open", "打开"),
                                                            ))
                                                            .clicked()
                                                        {
                                                            let p = if it.is_dir {
                                                                it.path.clone()
                                                            } else {
                                                                Path::new(&it.path)
                                                                    .parent()
                                                                    .map(|pp| {
                                                                        pp.to_string_lossy()
                                                                            .to_string()
                                                                    })
                                                                    .unwrap_or_else(|| {
                                                                        it.path.clone()
                                                                    })
                                                            };
                                                            open_path = Some(p);
                                                        }
                                                    });
                                                });
                                            });
                                    });
                            }

                            draw_hairline(ui, BORDER);

                            Frame::new()
                                .fill(BG_SURFACE)
                                .inner_margin(Margin::symmetric(20, 12))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.checkbox(
                                            permanent_delete,
                                            lang.t("Permanent delete", "永久删除"),
                                        );
                                        if *permanent_delete {
                                            ui.label(
                                                RichText::new(lang.t(
                                                    "Skips Recycle Bin, cannot be undone",
                                                    "跳过回收站，无法恢复",
                                                ))
                                                .size(11.5)
                                                .color(AMBER),
                                            );
                                        } else {
                                            ui.label(
                                                RichText::new(lang.t(
                                                    "Moves to Recycle Bin (recoverable)",
                                                    "移入回收站（可还原）",
                                                ))
                                                .size(11.5)
                                                .color(TEXT_MUTED),
                                            );
                                        }

                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            let btn_label = if selected_count > 0 {
                                                format!(
                                                    "{} ({})",
                                                    lang.t("Clean Cache", "清理缓存"),
                                                    fmt_bytes(selected_bytes as i64)
                                                )
                                            } else {
                                                lang.t("Clean Cache", "清理缓存").to_string()
                                            };
                                            let run_btn = ui.add_enabled(
                                                selected_count > 0,
                                                minimal_button(&btn_label, true),
                                            );
                                            if run_btn.clicked() {
                                                let chosen: Vec<CleanCandidate> = items
                                                    .iter()
                                                    .filter(|i| i.selected)
                                                    .cloned()
                                                    .collect();
                                                execute_payload = Some((
                                                    target_root.clone(),
                                                    chosen,
                                                    *permanent_delete,
                                                ));
                                            }
                                            if ui
                                                .add(minimal_button(
                                                    lang.t("Cancel", "取消"),
                                                    false,
                                                ))
                                                .clicked()
                                            {
                                                close_requested = true;
                                            }
                                        });
                                    });
                                });
                        }
                        CleanerStage::Executing { handle, .. } => {
                            let done = handle.done_items.load(Ordering::Relaxed);
                            let total = handle.total_items.max(1);
                            let freed = handle.freed_bytes.load(Ordering::Relaxed);
                            let frac = (done as f32 / total as f32).clamp(0.0, 1.0);
                            ui.vertical_centered(|ui| {
                                ui.add_space(135.0);
                                let title = if is_en {
                                    format!("Cleaning {done} / {total}...")
                                } else {
                                    format!("正在清理 {done} / {total}...")
                                };
                                ui.label(
                                    RichText::new(title)
                                        .size(14.5)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                                ui.add_space(12.0);
                                ui.horizontal(|ui| {
                                    ui.add_space(170.0);
                                    ui.set_width(440.0);
                                    draw_progress_bar(ui, frac, 6.0, TEXT_PRIMARY);
                                });
                                ui.add_space(10.0);
                                let sub = if is_en {
                                    format!(
                                        "Freed {} · In-use files are skipped automatically",
                                        fmt_bytes(freed as i64)
                                    )
                                } else {
                                    format!(
                                        "已释放 {} · 占用中文件会自动跳过",
                                        fmt_bytes(freed as i64)
                                    )
                                };
                                ui.label(RichText::new(sub).size(12.0).color(TEXT_SECONDARY));
                            });
                        }
                        CleanerStage::Done(res) => {
                            ui.vertical_centered(|ui| {
                                ui.add_space(115.0);
                                let title = if is_en {
                                    format!("Done · Freed {}", fmt_bytes(res.freed_bytes as i64))
                                } else {
                                    format!(
                                        "清理完成 · 已释放 {}",
                                        fmt_bytes(res.freed_bytes as i64)
                                    )
                                };
                                ui.label(
                                    RichText::new(title)
                                        .size(16.5)
                                        .strong()
                                        .color(GREEN_TEXT),
                                );
                                ui.add_space(10.0);
                                let summary = match (res.to_recycle_bin, is_en) {
                                    (true, true) => format!(
                                        "Cleaned {} items (moved to Recycle Bin)",
                                        res.deleted_count
                                    ),
                                    (false, true) => format!(
                                        "Cleaned {} items (permanently deleted)",
                                        res.deleted_count
                                    ),
                                    (true, false) => {
                                        format!("成功清理 {} 项（已移入回收站）", res.deleted_count)
                                    }
                                    (false, false) => {
                                        format!("成功清理 {} 项（已永久删除）", res.deleted_count)
                                    }
                                };
                                ui.label(RichText::new(summary).size(12.5).color(TEXT_SECONDARY));
                                if res.skipped_locked > 0 {
                                    ui.add_space(6.0);
                                    let skipped = if is_en {
                                        format!(
                                            "Skipped {} items (in use by another app or restricted)",
                                            res.skipped_locked
                                        )
                                    } else {
                                        format!(
                                            "自动跳过 {} 项（文件正被其他软件占用或无权限）",
                                            res.skipped_locked
                                        )
                                    };
                                    ui.label(RichText::new(skipped).size(12.0).color(AMBER));
                                }
                                ui.add_space(24.0);
                                ui.horizontal(|ui| {
                                    ui.add_space(280.0);
                                    if ui
                                        .add(minimal_button(
                                            lang.t("Rescan Folder", "刷新目录占用"),
                                            false,
                                        ))
                                        .clicked()
                                    {
                                        rescan_after_clean = Some(res.target_root.clone());
                                        close_requested = true;
                                    }
                                    if ui
                                        .add(minimal_button(lang.t("Done", "完成"), true))
                                        .clicked()
                                    {
                                        close_requested = true;
                                    }
                                });
                            });
                        }
                        CleanerStage::Closed => {}
                    }
                });
            });

        if let Some((root, chosen, perm)) = execute_payload {
            let handle = start_clean_execute(root.clone(), chosen, perm);
            self.cleaner_stage = CleanerStage::Executing {
                target_root: root,
                handle,
            };
        }
        if let Some(p) = open_path {
            self.open_in_explorer(&p);
        }
        if close_requested {
            if let CleanerStage::Scanning(h) = &self.cleaner_stage {
                h.cancel.store(true, Ordering::Relaxed);
            }
            self.cleaner_stage = CleanerStage::Closed;
        }
        if let Some(root) = rescan_after_clean {
            if !self.scan_progress.running {
                self.active_tab = MainTab::Explorer;
                self.trigger_scan(&root);
            }
        }
        if change_folder_requested {
            self.open_folder_picker(ctx, PickerPurpose::CleanFolder);
        }
    }
}

// ---------- UI Helper Components ----------

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let latin_candidates = [r"C:\Windows\Fonts\segoeui.ttf"];
    let cjk_candidates: &[(&str, u32)] = &[
        (r"C:\Windows\Fonts\msyh.ttc", 0),
        (r"C:\Windows\Fonts\Deng.ttf", 0),
        (r"C:\Windows\Fonts\simhei.ttf", 0),
    ];

    let mut prop_order: Vec<String> = Vec::new();
    let mut mono_order: Vec<String> = Vec::new();

    for path in latin_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("win_segoe".to_owned(), Arc::new(FontData::from_owned(bytes)));
            prop_order.push("win_segoe".to_owned());
            break;
        }
    }

    for (path, idx) in cjk_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fd = FontData::from_owned(bytes);
            fd.index = *idx;
            fonts.font_data.insert("win_cjk".to_owned(), Arc::new(fd));
            prop_order.push("win_cjk".to_owned());
            mono_order.push("win_cjk".to_owned());
            break;
        }
    }

    if let Some(fam) = fonts.families.get_mut(&FontFamily::Proportional) {
        for (pos, name) in prop_order.into_iter().enumerate() {
            fam.insert(pos, name);
        }
    }
    if let Some(fam) = fonts.families.get_mut(&FontFamily::Monospace) {
        for name in mono_order {
            fam.push(name);
        }
    }

    ctx.set_fonts(fonts);
}

fn apply_minimalist_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::light();
    visuals.panel_fill = BG_CANVAS;
    visuals.window_fill = BG_SURFACE;
    visuals.extreme_bg_color = BG_SURFACE;
    visuals.faint_bg_color = Color32::from_rgb(250, 250, 251);
    visuals.override_text_color = Some(TEXT_PRIMARY);

    visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = BG_SURFACE;
    visuals.widgets.inactive.weak_bg_fill = BG_SURFACE;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = BG_SUBTLE;
    visuals.widgets.hovered.weak_bg_fill = BG_SUBTLE;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(209, 213, 219));
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = Color32::from_rgb(229, 231, 235);
    visuals.widgets.active.weak_bg_fill = Color32::from_rgb(229, 231, 235);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(156, 163, 175));
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    visuals.selection.bg_fill = ACCENT_BLUE_SOFT;
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_BLUE);

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(10.0, 5.0);
    style.text_styles.insert(
        egui::TextStyle::Body,
        FontId::new(13.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        FontId::new(12.5, FontFamily::Proportional),
    );
    ctx.set_style(style);
}

fn minimal_button(text: &str, primary: bool) -> egui::Button<'_> {
    if primary {
        egui::Button::new(RichText::new(text).size(12.5).color(Color32::WHITE))
            .fill(TEXT_PRIMARY)
            .stroke(Stroke::new(1.0_f32, TEXT_PRIMARY))
            .corner_radius(CornerRadius::same(8))
    } else {
        egui::Button::new(RichText::new(text).size(12.0).color(TEXT_PRIMARY))
            .fill(BG_SURFACE)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(CornerRadius::same(8))
    }
}

fn ghost_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).size(12.0).color(TEXT_SECONDARY))
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(6))
}

fn segment_btn(ui: &mut egui::Ui, label: &str, active: bool) -> egui::Response {
    let btn = if active {
        egui::Button::new(RichText::new(label).size(12.5).strong().color(TEXT_PRIMARY))
            .fill(BG_SURFACE)
            .stroke(Stroke::new(1.0_f32, BORDER_LIGHT))
            .corner_radius(CornerRadius::same(7))
    } else {
        egui::Button::new(RichText::new(label).size(12.5).color(TEXT_SECONDARY))
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(7))
    };
    ui.add(btn)
}

fn pill_button(ui: &mut egui::Ui, label: &str, active: bool) -> egui::Response {
    let btn = if active {
        egui::Button::new(RichText::new(label).size(12.0).strong().color(ACCENT_BLUE))
            .fill(ACCENT_BLUE_SOFT)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(6))
    } else {
        egui::Button::new(RichText::new(label).size(12.0).color(TEXT_SECONDARY))
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(6))
    };
    ui.add(btn)
}

fn draw_minimal_switch(ui: &mut egui::Ui, on: bool, is_en: bool) -> egui::Response {
    let desired = Vec2::new(28.0, 16.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    let bg = if on {
        TEXT_PRIMARY
    } else {
        Color32::from_rgb(229, 231, 235)
    };
    ui.painter().rect_filled(rect, CornerRadius::same(8), bg);
    let cx = if on {
        rect.right() - 8.0
    } else {
        rect.left() + 8.0
    };
    ui.painter()
        .circle_filled(egui::pos2(cx, rect.center().y), 6.0, Color32::WHITE);
    response.on_hover_text(if is_en {
        "Event-driven notifications only; zero idle disk polling"
    } else {
        "仅接收系统事件通知，不扫盘、不唤醒休眠盘"
    })
}

fn draw_progress_bar(ui: &mut egui::Ui, frac: f32, height: f32, fill_color: Color32) {
    let width = ui.available_width().max(20.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let radius = CornerRadius::same((height / 2.0).ceil() as u8);
    ui.painter().rect_filled(rect, radius, BG_SUBTLE);
    let filled_w = (rect.width() * frac.clamp(0.0, 1.0)).max(if frac > 0.0 { 2.0 } else { 0.0 });
    if filled_w > 0.0 {
        let filled_rect = egui::Rect::from_min_size(rect.min, Vec2::new(filled_w, rect.height()));
        ui.painter().rect_filled(filled_rect, radius, fill_color);
    }
}

fn draw_hairline(ui: &mut egui::Ui, color: Color32) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 1.0), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::ZERO, color);
}

fn draw_badge(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    let galley = ui.painter().layout_no_wrap(
        text.to_string(),
        FontId::new(11.0, FontFamily::Proportional),
        fg,
    );
    let pad = Vec2::new(8.0, 3.0);
    let desired = galley.size() + pad * 2.0;
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(6), bg);
    ui.painter().galley(rect.min + pad, galley, fg);
}

fn draw_insight_tag(ui: &mut egui::Ui, ins: &FolderInsight, is_en: bool) {
    let (bg, fg) = match ins.safety {
        "safe" => (GREEN_SOFT, GREEN_TEXT),
        "caution" => (AMBER_SOFT, AMBER),
        _ => (BG_SUBTLE, TEXT_SECONDARY),
    };
    let galley = ui.painter().layout_no_wrap(
        ins.display_label(is_en).to_string(),
        FontId::new(10.5, FontFamily::Proportional),
        fg,
    );
    let pad = Vec2::new(7.0, 2.0);
    let desired = galley.size() + pad * 2.0;
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(9), bg);
    ui.painter().galley(rect.min + pad, galley, fg);
    resp.on_hover_text(ins.display_tip(is_en));
}

fn stat_inline(ui: &mut egui::Ui, label: &str, value: &str, value_color: Color32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        ui.label(RichText::new(label).size(12.0).color(TEXT_SECONDARY));
        ui.label(RichText::new(value).size(12.0).strong().color(value_color));
    });
}

fn empty_view(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space(70.0);
        ui.label(RichText::new(title).size(14.5).strong().color(TEXT_PRIMARY));
        ui.add_space(6.0);
        ui.label(RichText::new(subtitle).size(12.5).color(TEXT_MUTED));
        ui.add_space(70.0);
    });
}

pub fn build_app_icon() -> IconData {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let idx = (y * size + x) * 4;
            let dx = (x as f32 - 15.5).abs();
            let dy = (y as f32 - 15.5).abs();
            let in_round = (dx <= 13.0 && dy <= 15.0)
                || (dx <= 15.0 && dy <= 13.0)
                || ((dx - 11.0).max(0.0).hypot((dy - 11.0).max(0.0)) <= 4.0);
            if !in_round {
                continue;
            }
            let in_t_bar = (8..=11).contains(&y) && (8..=23).contains(&x);
            let in_t_stem = (11..=24).contains(&y) && (14..=17).contains(&x);
            let (r, g, b) = if in_t_bar || in_t_stem {
                (255, 255, 255)
            } else {
                (17, 24, 39)
            };
            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = 255;
        }
    }
    IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

// ---------- Formatting Helpers ----------

fn fmt_bytes(bytes: i64) -> String {
    let sign = if bytes < 0 { "-" } else { "" };
    let mut v = (bytes as i128).abs() as f64;
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{}{} B", sign, v.round() as u64)
    } else if v >= 100.0 {
        format!("{}{:.1} {}", sign, v, units[i])
    } else {
        format!("{}{:.2} {}", sign, v, units[i])
    }
}

fn fmt_delta_styled(bytes: i64) -> (String, Color32) {
    if bytes > 0 {
        (format!("+{}", fmt_bytes(bytes)), RED)
    } else if bytes < 0 {
        (fmt_bytes(bytes), GREEN_TEXT)
    } else {
        ("0 B".to_string(), TEXT_MUTED)
    }
}

fn short_root_label(path: &str) -> String {
    if path.len() <= 3 {
        return path.to_string();
    }
    let trimmed = path.trim_end_matches(['\\', '/']);
    let parts: Vec<&str> = trimmed
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() > 2 {
        let drive = parts[0];
        let last = parts[parts.len() - 1];
        if drive.ends_with(':') {
            return format!("{}\\...\\{}", drive, last);
        }
    }
    trimmed.to_string()
}

fn short_datetime(s: &str) -> &str {
    if s.len() >= 16 { &s[..16] } else { s }
}

fn now_unix_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn fmt_rel(now: i64, ts: i64, is_en: bool) -> String {
    if ts <= 0 {
        return "-".to_string();
    }
    let diff = (now - ts).max(0);
    if is_en {
        if diff < 60 {
            "just now".to_string()
        } else if diff < 3600 {
            format!("{}m ago", diff / 60)
        } else if diff < 86400 {
            format!("{}h ago", diff / 3600)
        } else if diff < 86400 * 30 {
            format!("{}d ago", diff / 86400)
        } else {
            format!("{}mo ago", diff / (86400 * 30))
        }
    } else if diff < 60 {
        "刚刚".to_string()
    } else if diff < 3600 {
        format!("{}分钟前", diff / 60)
    } else if diff < 86400 {
        format!("{}小时前", diff / 3600)
    } else if diff < 86400 * 30 {
        format!("{}天前", diff / 86400)
    } else {
        format!("{}个月前", diff / (86400 * 30))
    }
}

fn detect_quick_dirs() -> Vec<QuickDir> {
    let mut dirs = Vec::new();
    if let Ok(home) = std::env::var("USERPROFILE") {
        let candidates = [
            ("Desktop", "桌面 (Desktop)", format!("{}\\Desktop", home)),
            ("Downloads", "下载 (Downloads)", format!("{}\\Downloads", home)),
            ("Documents", "文档 (Documents)", format!("{}\\Documents", home)),
            ("User Home", "用户目录", home.clone()),
        ];
        for (en, zh, p) in candidates {
            if Path::new(&p).is_dir() {
                dirs.push(QuickDir {
                    label_en: en,
                    label_zh: zh,
                    path: p,
                });
            }
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if Path::new(&local).is_dir() {
            dirs.push(QuickDir {
                label_en: "AppData\\Local",
                label_zh: "软件缓存 (AppData\\Local)",
                path: local,
            });
        }
    }
    if let Ok(roaming) = std::env::var("APPDATA") {
        if Path::new(&roaming).is_dir() {
            dirs.push(QuickDir {
                label_en: "AppData\\Roaming",
                label_zh: "应用数据 (AppData\\Roaming)",
                path: roaming,
            });
        }
    }
    dirs
}

fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars < 10 {
        return s.to_string();
    }
    let head = max_chars / 2 - 2;
    let tail = max_chars - head - 3;
    let left: String = chars[..head].iter().collect();
    let right: String = chars[chars.len() - tail..].iter().collect();
    format!("{}...{}", left, right)
}
