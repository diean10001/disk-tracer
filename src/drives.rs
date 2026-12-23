use chrono::Local;
use parking_lot::RwLock;
use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW,
};

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_REMOTE: u32 = 4;
const DRIVE_CDROM: u32 = 5;
const DRIVE_RAMDISK: u32 = 6;

const HISTORY_CAPACITY: usize = 60;

#[derive(Debug, Clone)]
pub struct DriveHistoryPoint {
    pub timestamp: String,
    pub used_bytes: u64,
    pub delta_bytes: i64,
}

#[derive(Debug, Clone)]
pub struct DriveInfo {
    pub letter: String,        // e.g. "C:\\"
    pub name: String,          // e.g. "C:"
    pub label: String,         // Volume label (empty if unnamed)
    pub fs_type: String,       // e.g. "NTFS"
    pub drive_type: String,    // Chinese label
    pub drive_type_en: String, // English label
    pub is_fixed: bool,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
    pub usage_percent: f64,
    pub delta_bytes_recent: i64,
    pub session_delta_bytes: i64,
    pub history: Vec<DriveHistoryPoint>,
}

impl DriveInfo {
    pub fn display_label(&self, is_en: bool) -> &str {
        if !self.label.is_empty() {
            &self.label
        } else if is_en {
            &self.drive_type_en
        } else {
            &self.drive_type
        }
    }
}

struct DriveTracker {
    initial_used: u64,
    last_used: u64,
    history: VecDeque<DriveHistoryPoint>,
}

pub struct DriveMonitor {
    trackers: RwLock<HashMap<String, DriveTracker>>,
    latest: RwLock<Vec<DriveInfo>>,
}

impl DriveMonitor {
    pub fn new() -> Self {
        let monitor = Self {
            trackers: RwLock::new(HashMap::new()),
            latest: RwLock::new(Vec::new()),
        };
        monitor.sample();
        monitor
    }

    /// 通过原生 Win32 卷元数据查询（GetDiskFreeSpaceExW）采样各盘容量
    /// 零扫盘、零磁盘写入、不唤醒/惊动闲置扇区，微秒级完成
    pub fn sample(&self) -> Vec<DriveInfo> {
        let roots = list_logical_drives();
        let now_str = Local::now().format("%H:%M:%S").to_string();
        let mut trackers = self.trackers.write();
        let mut result = Vec::with_capacity(roots.len());

        for root in roots {
            let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
            let dtype_code = unsafe { GetDriveTypeW(wide.as_ptr()) };

            // 跳过光驱和无效盘符，避免触发光驱机械寻道
            if dtype_code == DRIVE_CDROM || dtype_code < 2 {
                continue;
            }

            let (drive_type, drive_type_en, is_fixed) = match dtype_code {
                DRIVE_FIXED => ("本地磁盘", "Local Disk", true),
                DRIVE_REMOVABLE => ("可移动磁盘", "Removable Disk", false),
                DRIVE_REMOTE => ("网络驱动器", "Network Drive", false),
                DRIVE_RAMDISK => ("内存盘", "RAM Disk", true),
                _ => ("其他磁盘", "Other Disk", false),
            };

            let mut free_available: u64 = 0;
            let mut total_bytes: u64 = 0;
            let mut total_free: u64 = 0;
            let ok = unsafe {
                GetDiskFreeSpaceExW(
                    wide.as_ptr(),
                    &mut free_available,
                    &mut total_bytes,
                    &mut total_free,
                )
            };
            if ok == 0 || total_bytes == 0 {
                continue;
            }

            let used_bytes = total_bytes.saturating_sub(total_free);
            let usage_percent = (used_bytes as f64 / total_bytes as f64) * 100.0;

            let (label, fs_type) = get_volume_label_and_fs(&wide);

            let tracker = trackers.entry(root.clone()).or_insert_with(|| DriveTracker {
                initial_used: used_bytes,
                last_used: used_bytes,
                history: VecDeque::with_capacity(HISTORY_CAPACITY),
            });

            let delta_recent = used_bytes as i64 - tracker.last_used as i64;
            let session_delta = used_bytes as i64 - tracker.initial_used as i64;
            tracker.last_used = used_bytes;

            if tracker.history.len() >= HISTORY_CAPACITY {
                tracker.history.pop_front();
            }
            tracker.history.push_back(DriveHistoryPoint {
                timestamp: now_str.clone(),
                used_bytes,
                delta_bytes: delta_recent,
            });

            let name = root.trim_end_matches('\\').to_string();
            result.push(DriveInfo {
                letter: root,
                name,
                label,
                fs_type,
                drive_type: drive_type.to_string(),
                drive_type_en: drive_type_en.to_string(),
                is_fixed,
                total_bytes,
                free_bytes: total_free,
                used_bytes,
                usage_percent: (usage_percent * 100.0).round() / 100.0,
                delta_bytes_recent: delta_recent,
                session_delta_bytes: session_delta,
                history: tracker.history.iter().cloned().collect(),
            });
        }

        *self.latest.write() = result.clone();
        result
    }

    pub fn snapshot(&self) -> Vec<DriveInfo> {
        self.latest.read().clone()
    }
}

fn list_logical_drives() -> Vec<String> {
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if len == 0 {
        return Vec::new();
    }
    let slice = &buf[..len.min(buf.len())];
    let mut drives = Vec::new();
    let mut start = 0;
    for (i, &ch) in slice.iter().enumerate() {
        if ch == 0 {
            if i > start {
                let s = OsString::from_wide(&slice[start..i])
                    .to_string_lossy()
                    .to_string();
                drives.push(s);
            }
            start = i + 1;
        }
    }
    drives
}

fn get_volume_label_and_fs(wide_root: &[u16]) -> (String, String) {
    let mut vol_name = [0u16; 261];
    let mut fs_name = [0u16; 64];
    let mut serial = 0u32;
    let mut max_comp = 0u32;
    let mut flags = 0u32;

    let ok = unsafe {
        GetVolumeInformationW(
            wide_root.as_ptr(),
            vol_name.as_mut_ptr(),
            vol_name.len() as u32,
            &mut serial,
            &mut max_comp,
            &mut flags,
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    if ok == 0 {
        return (String::new(), "未知".to_string());
    }

    let label = utf16_cstr_to_string(&vol_name);
    let fs = utf16_cstr_to_string(&fs_name);
    (label, if fs.is_empty() { "未知".to_string() } else { fs })
}

fn utf16_cstr_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..end])
        .to_string_lossy()
        .trim()
        .to_string()
}
