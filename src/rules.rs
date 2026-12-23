#[derive(Debug, Clone)]
pub struct FolderInsight {
    pub label: &'static str,
    pub label_en: &'static str,
    pub category: &'static str,
    pub safety: &'static str, // "safe" | "caution" | "system" | "normal"
    pub tip: &'static str,
    pub tip_en: &'static str,
}

impl FolderInsight {
    pub fn display_label(&self, is_en: bool) -> &'static str {
        if is_en { self.label_en } else { self.label }
    }

    pub fn display_tip(&self, is_en: bool) -> &'static str {
        if is_en { self.tip_en } else { self.tip }
    }
}

/// Static local folder path classifier (zero disk I/O)
pub fn analyze_folder_path(path: &str) -> Option<FolderInsight> {
    let lower = path.to_lowercase().replace('/', "\\");

    if ends_or_contains(&lower, "\\windows\\system32")
        || ends_or_contains(&lower, "\\windows\\syswow64")
        || ends_or_contains(&lower, "\\windows\\winsxs")
        || lower.ends_with(":\\windows")
    {
        return Some(FolderInsight {
            label: "Windows 系统核心",
            label_en: "Windows System",
            category: "system",
            safety: "system",
            tip: "系统关键文件，严禁手动删除；如需清理请使用系统自带磁盘清理。",
            tip_en: "Critical Windows system files. Do not delete manually.",
        });
    }
    if ends_or_contains(&lower, "\\programdata\\microsoft\\windows defender") {
        return Some(FolderInsight {
            label: "Windows 安全中心",
            label_en: "Windows Defender",
            category: "system",
            safety: "system",
            tip: "系统内置防病毒定义与引擎目录，禁止手动删除。",
            tip_en: "Built-in Windows Defender engine & definitions. Do not delete manually.",
        });
    }

    if ends_or_contains(&lower, "\\appdata\\local\\temp")
        || ends_or_contains(&lower, "\\windows\\temp")
    {
        return Some(FolderInsight {
            label: "临时文件 (Temp)",
            label_en: "Temp Files",
            category: "cache",
            safety: "safe",
            tip: "安装包解压与程序运行临时文件，关闭软件后可清理。",
            tip_en: "Installer and runtime temporary files. Can be cleaned when apps are closed.",
        });
    }
    if ends_or_contains(&lower, "\\windows\\softwaredistribution\\download")
        || ends_or_contains(&lower, "\\windows\\softwaredistribution")
    {
        return Some(FolderInsight {
            label: "Windows 更新缓存",
            label_en: "Windows Update Cache",
            category: "cache",
            safety: "safe",
            tip: "系统更新安装包缓存，更新完成后可释放。",
            tip_en: "Downloaded Windows Update packages. Can be freed after updates finish.",
        });
    }
    if ends_or_contains(&lower, "\\nvidia\\dxcache")
        || ends_or_contains(&lower, "\\nvidia\\glcache")
        || ends_or_contains(&lower, "\\nvidia corporation\\nv_cache")
        || ends_or_contains(&lower, "\\amd\\dxcache")
        || ends_or_contains(&lower, "\\intel\\shadercache")
        || ends_or_contains(&lower, "\\d3dscache")
    {
        return Some(FolderInsight {
            label: "显卡着色器缓存",
            label_en: "GPU Shader Cache",
            category: "cache",
            safety: "safe",
            tip: "游戏编译着色器缓存，清理后下次开游戏会自动重建。",
            tip_en: "Compiled GPU shader cache. Rebuilt automatically when launching games.",
        });
    }
    if ends_or_contains(&lower, "\\google\\chrome\\user data")
        && (lower.contains("\\cache") || lower.contains("\\code cache"))
    {
        return Some(FolderInsight {
            label: "Chrome 缓存",
            label_en: "Chrome Cache",
            category: "cache",
            safety: "safe",
            tip: "网页图片与脚本缓存，清理不影响书签和密码。",
            tip_en: "Browser asset & script cache. Cleaning does not affect bookmarks or passwords.",
        });
    }
    if ends_or_contains(&lower, "\\microsoft\\edge\\user data")
        && (lower.contains("\\cache") || lower.contains("\\code cache"))
    {
        return Some(FolderInsight {
            label: "Edge 缓存",
            label_en: "Edge Cache",
            category: "cache",
            safety: "safe",
            tip: "Edge 网页缓存文件，可清理。",
            tip_en: "Edge web cache files. Can be cleared without losing user data.",
        });
    }
    if ends_or_contains(&lower, "\\npm-cache")
        || ends_or_contains(&lower, "\\pnpm\\store")
        || ends_or_contains(&lower, "\\.pnpm-store")
        || ends_or_contains(&lower, "\\yarn\\cache")
        || ends_or_contains(&lower, "\\pip\\cache")
        || ends_or_contains(&lower, "\\.cargo\\registry")
        || ends_or_contains(&lower, "\\.gradle\\caches")
        || ends_or_contains(&lower, "\\.m2\\repository")
        || ends_or_contains(&lower, "\\nuget\\packages")
    {
        return Some(FolderInsight {
            label: "包管理器缓存",
            label_en: "Package Cache",
            category: "dev",
            safety: "safe",
            tip: "npm/pnpm/pip/Cargo/Gradle 等依赖缓存，构建时会按需重新下载。",
            tip_en: "Package manager cache (npm/pip/Cargo/Gradle). Re-downloaded on demand.",
        });
    }
    if ends_or_contains(&lower, "\\node_modules")
        || ends_or_contains(&lower, "\\target\\debug")
        || ends_or_contains(&lower, "\\target\\release")
        || ends_or_contains(&lower, "\\__pycache__")
    {
        return Some(FolderInsight {
            label: "构建/依赖产物",
            label_en: "Build Output",
            category: "dev",
            safety: "safe",
            tip: "旧项目的编译产物或 node_modules，不需要维护的项目可直接清理。",
            tip_en: "Project build output or dependencies that can be rebuilt/reinstalled.",
        });
    }
    if ends_or_contains(&lower, "\\crashdumps") || ends_or_contains(&lower, "\\minidump") {
        return Some(FolderInsight {
            label: "崩溃转储日志",
            label_en: "Crash Dumps",
            category: "log",
            safety: "safe",
            tip: "软件闪退/蓝屏生成的内存转储文件，排查完后可删除。",
            tip_en: "App or system crash memory dumps. Can be removed if not debugging.",
        });
    }

    if ends_or_contains(&lower, "\\wechat files") || ends_or_contains(&lower, "\\xwechat_files") {
        return Some(FolderInsight {
            label: "微信本地文件",
            label_en: "WeChat Data",
            category: "social",
            safety: "caution",
            tip: "包含聊天记录与文件，建议在微信「设置 → 文件管理」中清理或迁移目录。",
            tip_en: "Contains chat history & files. Manage or relocate inside WeChat settings.",
        });
    }
    if ends_or_contains(&lower, "\\tencent files") {
        return Some(FolderInsight {
            label: "QQ 本地文件",
            label_en: "QQ Data",
            category: "social",
            safety: "caution",
            tip: "包含 QQ 历史图片/视频/文件，建议在 QQ 设置内清理或迁移路径。",
            tip_en: "Contains QQ media and files. Manage or relocate inside QQ settings.",
        });
    }
    if ends_or_contains(&lower, "\\jianyingpro") || ends_or_contains(&lower, "\\capcut") {
        return Some(FolderInsight {
            label: "剪映 / CapCut 草稿",
            label_en: "CapCut Drafts",
            category: "media",
            safety: "caution",
            tip: "草稿素材和代理文件非常占空间，完工视频可在软件内清理缓存与旧草稿。",
            tip_en: "Video drafts and proxy media. Clear finished projects inside CapCut.",
        });
    }
    if ends_or_contains(&lower, "\\adobe\\common\\media cache") {
        return Some(FolderInsight {
            label: "Adobe 媒体缓存",
            label_en: "Adobe Media Cache",
            category: "media",
            safety: "safe",
            tip: "PR/AE 渲染预览缓存，项目导完后可清空。",
            tip_en: "Premiere/AE media cache. Can be cleared after exporting projects.",
        });
    }
    if ends_or_contains(&lower, "\\docker\\wsl")
        || ends_or_contains(&lower, "\\packages\\canonicalgrouplimited")
        || ends_or_contains(&lower, "\\wsl")
    {
        return Some(FolderInsight {
            label: "Docker / WSL 虚拟盘",
            label_en: "Docker / WSL",
            category: "dev",
            safety: "caution",
            tip: "包含容器镜像或 Linux 子系统虚拟盘（vhdx），建议用 docker system prune 释放。",
            tip_en: "Container images or WSL virtual disks (vhdx). Prune via Docker/WSL CLI.",
        });
    }
    if ends_or_contains(&lower, "\\steam\\steamapps") || ends_or_contains(&lower, "\\epic games") {
        return Some(FolderInsight {
            label: "游戏目录",
            label_en: "Game Library",
            category: "game",
            safety: "caution",
            tip: "大型游戏本体或工坊模组，建议通过 Steam/Epic 客户端卸载或迁移盘符。",
            tip_en: "Installed games and workshop mods. Uninstall or move via Steam/Epic.",
        });
    }
    if ends_or_contains(&lower, "\\downloads") {
        return Some(FolderInsight {
            label: "下载目录",
            label_en: "Downloads",
            category: "personal",
            safety: "caution",
            tip: "常堆积旧安装包、压缩包和临时视频，按时间排序检查最容易腾出空间。",
            tip_en: "Often accumulates old installers and archives. Sort by date to review.",
        });
    }
    if ends_or_contains(&lower, "\\desktop") {
        return Some(FolderInsight {
            label: "桌面文件",
            label_en: "Desktop",
            category: "personal",
            safety: "caution",
            tip: "桌面默认位于 C 盘，大文件建议移到其他盘。",
            tip_en: "Stored on the system drive by default. Consider moving large files.",
        });
    }
    if ends_or_contains(&lower, "\\appdata\\local")
        || ends_or_contains(&lower, "\\appdata\\roaming")
    {
        return Some(FolderInsight {
            label: "软件数据 (AppData)",
            label_en: "AppData",
            category: "app",
            safety: "caution",
            tip: "存放各类软件配置与缓存，请展开子文件夹确认具体软件后再决定是否清理。",
            tip_en: "Application settings and caches. Inspect subfolders before removing.",
        });
    }
    if ends_or_contains(&lower, "\\program files")
        || ends_or_contains(&lower, "\\program files (x86)")
    {
        return Some(FolderInsight {
            label: "已安装程序",
            label_en: "Program Files",
            category: "app",
            safety: "system",
            tip: "软件主程序目录，如需删除请通过「设置 → 应用」正常卸载。",
            tip_en: "Installed programs. Remove via Windows Settings -> Apps.",
        });
    }

    None
}

fn ends_or_contains(lower: &str, needle: &str) -> bool {
    lower.ends_with(needle) || lower.contains(&format!("{needle}\\"))
}
