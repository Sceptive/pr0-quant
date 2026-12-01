//! Interactive terminal UI.

mod app;
mod modals;
pub mod theme;
mod ui;

use crate::{Global, Settings};
use anyhow::Result;

pub async fn run(g: Global, s: Settings) -> Result<i32> {
    // Theme: --theme / PR0QUANT_THEME, else the saved choice, else Nord.
    let name = match &g.theme {
        Some(n) => n.clone(),
        None => s.store.as_ref().and_then(|st| st.setting("theme")).unwrap_or_else(|| theme::DEFAULT.into()),
    };
    match theme::index_of(&name) {
        Some(i) => theme::set(i),
        None if g.theme.is_some() => anyhow::bail!("unknown theme {name:?}; available: {}", theme::names()),
        None => theme::set(0),
    }
    let mut terminal = ratatui::init();
    let res = app::App::new(g, s).run(&mut terminal).await;
    ratatui::restore();
    match res {
        Ok(Some(msg)) => {
            println!("{msg}");
            Ok(0)
        }
        Ok(None) => Ok(0),
        Err(e) => Err(e),
    }
}
