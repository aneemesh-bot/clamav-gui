mod app;
mod components;
mod ui;
mod workers;

use relm4::prelude::*;
use app::AppModel;

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter("clamav_gui=debug,warn")
        .init();

    let app = RelmApp::new("org.clamtalos.clamav-gui");
    relm4::set_global_css(include_str!("style.css"));
    app.run::<AppModel>(());
}
