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

/// Ship our own `+`/`-` symbolic icons for the settings spin rows so they render
/// regardless of the user's system icon theme. Some third-party themes (e.g.
/// Breeze-derived ones) provide `value-increase/decrease-symbolic` SVGs that
/// GTK4's symbolic-recolor pipeline renders blank. We write a tiny override
/// theme that *inherits* the user's current theme — so only these two icons are
/// replaced, every other icon keeps the user's look.
pub fn install_bundled_icons() {
    use relm4::gtk;

    const THEME: &str = "clamav-gui-bundled";

    let Some(display) = gtk::gdk::Display::default() else {
        return;
    };
    let icon_theme = gtk::IconTheme::for_display(&display);

    let current = icon_theme.theme_name().to_string();
    if current == THEME {
        return;
    }

    let Some(base) = std::env::var_os("XDG_CACHE_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".cache"))
        })
        .map(|p| p.join("clamav-gui").join("icons"))
    else {
        return;
    };

    let actions_dir = base.join(THEME).join("scalable").join("actions");
    if std::fs::create_dir_all(&actions_dir).is_err() {
        return;
    }

    let inherits = if current.is_empty() {
        "Adwaita,hicolor".to_string()
    } else {
        format!("{current},Adwaita,hicolor")
    };
    let index = format!(
        "[Icon Theme]\nName={THEME}\nComment=Bundled icons for clamav-gui\n\
         Inherits={inherits}\nDirectories=scalable/actions\n\n\
         [scalable/actions]\nContext=Actions\nSize=16\nMinSize=8\nMaxSize=512\nType=Scalable\n"
    );
    let _ = std::fs::write(base.join(THEME).join("index.theme"), index);
    let _ = std::fs::write(
        actions_dir.join("value-increase-symbolic.svg"),
        include_str!("../data/icons/scalable/actions/value-increase-symbolic.svg"),
    );
    let _ = std::fs::write(
        actions_dir.join("value-decrease-symbolic.svg"),
        include_str!("../data/icons/scalable/actions/value-decrease-symbolic.svg"),
    );

    icon_theme.add_search_path(&base);
    // The per-display IconTheme is a singleton; its theme name is bound to
    // GtkSettings and must be switched there rather than via set_theme_name().
    let settings = gtk::Settings::for_display(&display);
    settings.set_gtk_icon_theme_name(Some(THEME));
}
