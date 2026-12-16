//! Project tasks for Apollo: `cargo xtask install`, `install --from stable`,
//! `uninstall`, `icons`, `package` and `manifest`. See `neo_xtask`.

use std::process::ExitCode;

use neo_theme::{Color, icons};
use neo_xtask::{AppInfo, Project};

const APPS: &[AppInfo] = &[
    AppInfo { bin: "neo-apollo", id: "org.neo.Apollo", name: "Apollo", former: "Apollo", glyph: icons::SPARKLES, top: Color::hex(0xFFC857), bottom: Color::hex(0xE0731D), ink: Color::WHITE, background: true },
];

fn main() -> ExitCode {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("xtask lives in the workspace").to_path_buf();
    neo_xtask::main(Project { root, apps: APPS, repository: env!("CARGO_PKG_REPOSITORY") })
}
