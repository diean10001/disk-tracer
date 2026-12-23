#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![allow(dead_code)]

mod app;
mod cleaner;
mod drives;
mod rules;
mod scanner;
mod watcher;

use app::{Lang, TracerApp, build_app_icon};
use eframe::egui::ViewportBuilder;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let initial_scan = args
        .windows(2)
        .find(|w| w[0] == "--scan")
        .map(|w| w[1].clone());
    let initial_clean = args
        .windows(2)
        .find(|w| w[0] == "--clean")
        .map(|w| w[1].clone());
    let initial_lang = match args
        .windows(2)
        .find(|w| w[0] == "--lang")
        .map(|w| w[1].to_lowercase())
        .as_deref()
    {
        Some("zh") | Some("cn") | Some("zh-cn") => Lang::Zh,
        _ => Lang::En,
    };

    let native_options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_title("Tracer")
            .with_inner_size([1140.0, 720.0])
            .with_min_inner_size([880.0, 540.0])
            .with_icon(build_app_icon()),
        centered: true,
        ..Default::default()
    };

    eframe::run_native(
        "Tracer",
        native_options,
        Box::new(move |cc| {
            Ok(Box::new(TracerApp::new(
                cc,
                initial_lang,
                initial_scan,
                initial_clean,
            )))
        }),
    )
}
