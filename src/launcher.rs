//! The start screen, shown when circuitchat runs without arguments: open a
//! profile or start a temporary session, then choose how to connect. It
//! only gathers choices; Tor starts once it closes.

use std::error::Error;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::{
    DefaultTerminal, Frame,
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
};
use zeroize::Zeroize;

use crate::cli::{Mode, check_bridge, normalize_onion};
use crate::paths::is_valid_profile_name;

/// Choices for "end session after", in minutes; 0 is never.
const TIMEOUTS: [u64; 6] = [0, 15, 30, 60, 120, 240];

/// Access to the profiles on disk, behind a trait so tests can fake it.
pub trait Profiles {
    /// An opened profile's history database.
    type Store;
    fn list(&self) -> Vec<String>;
    /// Opens a profile, creating it if it does not exist.
    fn open(&self, name: &str, passphrase: &str) -> Result<(Self::Store, Saved), String>;
    fn delete(&self, name: &str) -> Result<(), String>;
}

/// What an opened profile remembers.
#[derive(Debug, Default)]
pub struct Saved {
    /// The address it last connected to.
    pub peer: Option<String>,
    pub bridges: Vec<String>,
}

pub struct Opened<S> {
    pub name: String,
    pub store: S,
    peer: Option<String>,
}

/// What the start screen decided.
pub struct Start<S> {
    pub mode: Mode,
    /// None for a temporary session.
    pub profile: Option<Opened<S>>,
    /// None to chat without a session password.
    pub password: Option<String>,
    /// With a profile, this replaces its saved bridges.
    pub bridges: Vec<String>,
    /// 0 for no time limit.
    pub timeout_mins: u64,
    /// Temporary sessions: keep Tor's relay list for a faster start.
    pub keep_tor_cache: bool,
}

pub enum Step<S> {
    Continue,
    Quit,
    Start(Start<S>),
}

/// A session being set up: the profile, if any, and its options.
struct Setup<S> {
    profile: Option<Opened<S>>,
    bridges: Vec<String>,
    timeout_mins: u64,
    keep_tor_cache: bool,
}

impl<S> Setup<S> {
    fn new(profile: Option<Opened<S>>, bridges: Vec<String>) -> Self {
        Setup { profile, bridges, timeout_mins: 0, keep_tor_cache: false }
    }
}

enum Screen<S> {
    Home,
    Unlock { name: String, input: String },
    NewName { input: String },
    NewPassphrase { name: String, input: String },
    ConfirmPassphrase { name: String, first: String, input: String },
    Delete { name: String },
    Connect { setup: Setup<S>, cursor: usize },
    Bridges { setup: Setup<S>, cursor: usize },
    AddBridge { setup: Setup<S>, input: String },
    Address { setup: Setup<S>, input: String },
    Password { setup: Setup<S>, mode: Mode, input: String },
}

#[derive(Clone, PartialEq)]
enum Action {
    Reconnect(String),
    NewAddress,
    Listen,
    Bridges,
    Timeout,
    TorCache,
}

fn connect_actions<S>(setup: &Setup<S>) -> Vec<(String, Action)> {
    let mut actions = Vec::new();
    if let Some(peer) = setup.profile.as_ref().and_then(|p| p.peer.clone()) {
        actions.push((format!("connect to {}", short_onion(&peer)), Action::Reconnect(peer)));
        actions.push(("connect to a different address".to_string(), Action::NewAddress));
    } else {
        actions.push(("connect to an address".to_string(), Action::NewAddress));
    }
    actions.push(("listen for a connection".to_string(), Action::Listen));
    let bridges = match setup.bridges.len() {
        0 => "none".to_string(),
        n => n.to_string(),
    };
    actions.push((format!("bridges: {}", bridges), Action::Bridges));
    let timeout = match setup.timeout_mins {
        0 => "never".to_string(),
        m => format!("{} minutes", m),
    };
    actions.push((format!("end session after: {}", timeout), Action::Timeout));
    // Profiles always keep it; only temporary sessions have the choice.
    if setup.profile.is_none() {
        let cache = if setup.keep_tor_cache {
            "keep (faster start)"
        } else {
            "download each time"
        };
        actions.push((format!("tor relay list: {}", cache), Action::TorCache));
    }
    actions
}

fn next_timeout(current: u64, forward: bool) -> u64 {
    let i = TIMEOUTS.iter().position(|&t| t == current).unwrap_or(0);
    let n = TIMEOUTS.len();
    TIMEOUTS[if forward { (i + 1) % n } else { (i + n - 1) % n }]
}

fn short_onion(addr: &str) -> String {
    match addr.get(..8) {
        Some(start) if addr.len() > 16 => format!("{}...onion", start),
        _ => addr.to_string(),
    }
}

fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        format!("{}...", text.chars().take(max.saturating_sub(3)).collect::<String>())
    }
}

/// Applies a key to a text field.
fn edit(input: &mut String, key: &KeyEvent) {
    match key.code {
        KeyCode::Char(c) if !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) => {
            input.push(c)
        }
        KeyCode::Backspace => {
            input.pop();
        }
        _ => {}
    }
}

fn move_cursor(cursor: &mut usize, len: usize, key: &KeyEvent) {
    match key.code {
        KeyCode::Up | KeyCode::Char('k') => *cursor = cursor.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => *cursor = (*cursor + 1).min(len.saturating_sub(1)),
        _ => {}
    }
}

pub struct Launcher<P: Profiles> {
    profiles: P,
    names: Vec<String>,
    cursor: usize,
    screen: Screen<P::Store>,
    error: Option<String>,
}

impl<P: Profiles> Launcher<P> {
    pub fn new(profiles: P) -> Self {
        let names = profiles.list();
        Launcher {
            profiles,
            names,
            cursor: 0,
            screen: Screen::Home,
            error: None,
        }
    }

    fn refresh(&mut self) {
        self.names = self.profiles.list();
        self.cursor = self.cursor.min(self.names.len() + 1);
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Step<P::Store> {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Step::Quit;
        }
        self.error = None;
        let screen = std::mem::replace(&mut self.screen, Screen::Home);
        let (screen, step) = self.next(screen, key);
        self.screen = screen;
        step
    }

    fn opened(&self, name: String, store: P::Store, saved: Saved) -> Screen<P::Store> {
        let profile = Opened { name, store, peer: saved.peer };
        Screen::Connect { setup: Setup::new(Some(profile), saved.bridges), cursor: 0 }
    }

    fn next(&mut self, screen: Screen<P::Store>, key: KeyEvent) -> (Screen<P::Store>, Step<P::Store>) {
        use Step::Continue;
        match screen {
            Screen::Home => {
                let new_profile = self.names.len();
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => return (Screen::Home, Step::Quit),
                    KeyCode::Char('n') => return (Screen::NewName { input: String::new() }, Continue),
                    KeyCode::Char('d') | KeyCode::Delete if self.cursor < new_profile => {
                        let name = self.names[self.cursor].clone();
                        return (Screen::Delete { name }, Continue);
                    }
                    KeyCode::Enter => {
                        let screen = if self.cursor < new_profile {
                            Screen::Unlock {
                                name: self.names[self.cursor].clone(),
                                input: String::new(),
                            }
                        } else if self.cursor == new_profile {
                            Screen::NewName { input: String::new() }
                        } else {
                            Screen::Connect { setup: Setup::new(None, Vec::new()), cursor: 0 }
                        };
                        return (screen, Continue);
                    }
                    _ => move_cursor(&mut self.cursor, new_profile + 2, &key),
                }
                (Screen::Home, Continue)
            }

            Screen::Unlock { name, mut input } => match key.code {
                KeyCode::Esc => {
                    input.zeroize();
                    (Screen::Home, Continue)
                }
                KeyCode::Enter if input.is_empty() => {
                    self.error = Some("enter the profile's passphrase".into());
                    (Screen::Unlock { name, input }, Continue)
                }
                KeyCode::Enter => {
                    let opened = self.profiles.open(&name, &input);
                    input.zeroize();
                    match opened {
                        Ok((store, saved)) => (self.opened(name, store, saved), Continue),
                        Err(e) => {
                            self.error = Some(e);
                            (Screen::Unlock { name, input }, Continue)
                        }
                    }
                }
                _ => {
                    edit(&mut input, &key);
                    (Screen::Unlock { name, input }, Continue)
                }
            },

            Screen::NewName { mut input } => match key.code {
                KeyCode::Esc => (Screen::Home, Continue),
                KeyCode::Enter => {
                    if !is_valid_profile_name(&input) {
                        self.error = Some("use up to 32 letters, digits, - or _".into());
                        (Screen::NewName { input }, Continue)
                    } else if self.names.contains(&input) {
                        self.error = Some(format!("there is already a profile named '{}'", input));
                        (Screen::NewName { input }, Continue)
                    } else {
                        (Screen::NewPassphrase { name: input, input: String::new() }, Continue)
                    }
                }
                _ => {
                    edit(&mut input, &key);
                    (Screen::NewName { input }, Continue)
                }
            },

            Screen::NewPassphrase { name, mut input } => match key.code {
                KeyCode::Esc => {
                    input.zeroize();
                    (Screen::NewName { input: name }, Continue)
                }
                KeyCode::Enter if input.is_empty() => {
                    self.error = Some("the passphrase cannot be empty".into());
                    (Screen::NewPassphrase { name, input }, Continue)
                }
                KeyCode::Enter => (
                    Screen::ConfirmPassphrase { name, first: input, input: String::new() },
                    Continue,
                ),
                _ => {
                    edit(&mut input, &key);
                    (Screen::NewPassphrase { name, input }, Continue)
                }
            },

            Screen::ConfirmPassphrase { name, mut first, mut input } => match key.code {
                KeyCode::Esc => {
                    first.zeroize();
                    input.zeroize();
                    (Screen::NewPassphrase { name, input: String::new() }, Continue)
                }
                KeyCode::Enter => {
                    let matches = input == first;
                    input.zeroize();
                    if !matches {
                        first.zeroize();
                        self.error = Some("the passphrases do not match, try again".into());
                        return (Screen::NewPassphrase { name, input: String::new() }, Continue);
                    }
                    let opened = self.profiles.open(&name, &first);
                    first.zeroize();
                    self.refresh();
                    match opened {
                        Ok((store, saved)) => {
                            if let Some(i) = self.names.iter().position(|n| *n == name) {
                                self.cursor = i;
                            }
                            (self.opened(name, store, saved), Continue)
                        }
                        Err(e) => {
                            self.error = Some(format!("could not create the profile: {}", e));
                            (Screen::Home, Continue)
                        }
                    }
                }
                _ => {
                    edit(&mut input, &key);
                    (Screen::ConfirmPassphrase { name, first, input }, Continue)
                }
            },

            Screen::Delete { name } => {
                if key.code == KeyCode::Char('y') {
                    if let Err(e) = self.profiles.delete(&name) {
                        self.error = Some(format!("could not delete '{}': {}", name, e));
                    }
                    self.refresh();
                }
                (Screen::Home, Continue)
            }

            Screen::Connect { mut setup, mut cursor } => {
                let actions = connect_actions(&setup);
                let action = actions[cursor].1.clone();
                match (key.code, action) {
                    (KeyCode::Esc, _) => (Screen::Home, Continue),
                    (KeyCode::Enter, Action::Reconnect(peer)) => (
                        Screen::Password { setup, mode: Mode::Initiate(peer), input: String::new() },
                        Continue,
                    ),
                    (KeyCode::Enter, Action::NewAddress) => {
                        (Screen::Address { setup, input: String::new() }, Continue)
                    }
                    (KeyCode::Enter, Action::Listen) => (
                        Screen::Password { setup, mode: Mode::Listen, input: String::new() },
                        Continue,
                    ),
                    (KeyCode::Enter, Action::Bridges) => (Screen::Bridges { setup, cursor: 0 }, Continue),
                    (KeyCode::Enter | KeyCode::Right | KeyCode::Char('l'), Action::Timeout) => {
                        setup.timeout_mins = next_timeout(setup.timeout_mins, true);
                        (Screen::Connect { setup, cursor }, Continue)
                    }
                    (KeyCode::Left | KeyCode::Char('h'), Action::Timeout) => {
                        setup.timeout_mins = next_timeout(setup.timeout_mins, false);
                        (Screen::Connect { setup, cursor }, Continue)
                    }
                    (
                        KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right,
                        Action::TorCache,
                    ) => {
                        setup.keep_tor_cache = !setup.keep_tor_cache;
                        (Screen::Connect { setup, cursor }, Continue)
                    }
                    _ => {
                        move_cursor(&mut cursor, actions.len(), &key);
                        (Screen::Connect { setup, cursor }, Continue)
                    }
                }
            }

            Screen::Bridges { mut setup, mut cursor } => {
                let add = setup.bridges.len();
                match key.code {
                    KeyCode::Esc => {
                        let cursor = connect_actions(&setup)
                            .iter()
                            .position(|(_, a)| *a == Action::Bridges)
                            .unwrap_or(0);
                        (Screen::Connect { setup, cursor }, Continue)
                    }
                    KeyCode::Char('a') => (Screen::AddBridge { setup, input: String::new() }, Continue),
                    KeyCode::Enter if cursor == add => {
                        (Screen::AddBridge { setup, input: String::new() }, Continue)
                    }
                    KeyCode::Char('d') | KeyCode::Delete if cursor < add => {
                        setup.bridges.remove(cursor);
                        (Screen::Bridges { setup, cursor }, Continue)
                    }
                    _ => {
                        move_cursor(&mut cursor, add + 1, &key);
                        (Screen::Bridges { setup, cursor }, Continue)
                    }
                }
            }

            Screen::AddBridge { mut setup, mut input } => match key.code {
                KeyCode::Esc => {
                    let cursor = setup.bridges.len();
                    (Screen::Bridges { setup, cursor }, Continue)
                }
                KeyCode::Enter => match check_bridge(&input) {
                    Ok(line) if setup.bridges.contains(&line) => {
                        self.error = Some("that bridge is already in the list".into());
                        (Screen::AddBridge { setup, input }, Continue)
                    }
                    Ok(line) => {
                        setup.bridges.push(line);
                        let cursor = setup.bridges.len();
                        (Screen::Bridges { setup, cursor }, Continue)
                    }
                    Err(e) => {
                        self.error = Some(e);
                        (Screen::AddBridge { setup, input }, Continue)
                    }
                },
                _ => {
                    edit(&mut input, &key);
                    (Screen::AddBridge { setup, input }, Continue)
                }
            },

            Screen::Address { setup, mut input } => match key.code {
                KeyCode::Esc => (Screen::Connect { setup, cursor: 0 }, Continue),
                KeyCode::Enter => match normalize_onion(&input) {
                    Ok(addr) => (
                        Screen::Password { setup, mode: Mode::Initiate(addr), input: String::new() },
                        Continue,
                    ),
                    Err(_) => {
                        self.error = Some("not an onion address (56 characters a-z and 2-7)".into());
                        (Screen::Address { setup, input }, Continue)
                    }
                },
                _ => {
                    edit(&mut input, &key);
                    (Screen::Address { setup, input }, Continue)
                }
            },

            Screen::Password { setup, mode, mut input } => match key.code {
                KeyCode::Esc => {
                    input.zeroize();
                    (Screen::Connect { setup, cursor: 0 }, Continue)
                }
                KeyCode::Enter => {
                    let password = if input.is_empty() { None } else { Some(input) };
                    let start = Start {
                        mode,
                        profile: setup.profile,
                        password,
                        bridges: setup.bridges,
                        timeout_mins: setup.timeout_mins,
                        keep_tor_cache: setup.keep_tor_cache,
                    };
                    (Screen::Home, Step::Start(start))
                }
                _ => {
                    edit(&mut input, &key);
                    (Screen::Password { setup, mode, input }, Continue)
                }
            },
        }
    }

    pub fn draw(&self, frame: &mut Frame) {
        let dim = Style::default().fg(Color::DarkGray);
        let item = |text: String, selected: bool| {
            if selected {
                Line::from(Span::styled(
                    format!(" > {}", text),
                    Style::default().add_modifier(Modifier::REVERSED),
                ))
            } else {
                Line::from(format!("   {}", text))
            }
        };
        let field = |label: &str, value: &str, secret: bool| {
            let shown = if secret { "*".repeat(value.chars().count()) } else { value.to_string() };
            Line::from(vec![
                Span::raw(format!(" {}", label)),
                Span::raw(shown),
                Span::styled("_", Style::default().add_modifier(Modifier::SLOW_BLINK)),
            ])
        };
        let note = |text: &str| Line::from(Span::styled(format!(" {}", text), dim));

        let mut lines = vec![Line::from("")];
        let (title, hint) = match &self.screen {
            Screen::Home => {
                if self.names.is_empty() {
                    lines.push(note("no profiles yet"));
                } else {
                    lines.push(note("profiles"));
                }
                for (i, name) in self.names.iter().enumerate() {
                    lines.push(item(name.clone(), i == self.cursor));
                }
                let n = self.names.len();
                lines.push(item("+ new profile".into(), self.cursor == n));
                lines.push(Line::from(""));
                lines.push(item("temporary session".into(), self.cursor == n + 1));
                lines.push(note("  a new address every time, nothing saved"));
                let hint = if self.cursor < n {
                    "enter: open - n: new profile - d: delete - q: quit"
                } else {
                    "enter: choose - n: new profile - q: quit"
                };
                ("circuitchat".to_string(), hint)
            }
            Screen::Unlock { name, input } => {
                lines.push(field("passphrase: ", input, true));
                (format!("profile {}", name), "enter: open - esc: back")
            }
            Screen::NewName { input } => {
                lines.push(note("a profile keeps its own onion address, encrypted"));
                lines.push(note("history, settings and bridges."));
                lines.push(Line::from(""));
                lines.push(field("name: ", input, false));
                lines.push(note("letters, digits, - and _"));
                ("new profile".to_string(), "enter: next - esc: back")
            }
            Screen::NewPassphrase { name, input } | Screen::ConfirmPassphrase { name, input, .. } => {
                let confirming = matches!(self.screen, Screen::ConfirmPassphrase { .. });
                lines.push(note("encrypts this profile's history and settings."));
                lines.push(note("it cannot be recovered if you forget it."));
                lines.push(Line::from(""));
                let label = if confirming { "confirm passphrase: " } else { "passphrase: " };
                lines.push(field(label, input, true));
                (format!("new profile {}", name), "enter: next - esc: back")
            }
            Screen::Delete { name } => {
                lines.push(Line::from(format!(" delete profile '{}'?", name)));
                lines.push(Line::from(""));
                lines.push(note("its onion address, history, settings and bridges"));
                lines.push(note("are deleted for good."));
                ("delete profile".to_string(), "y: delete - any other key: keep")
            }
            Screen::Connect { setup, cursor } => {
                if setup.profile.is_none() {
                    lines.push(note("a new onion address, nothing saved"));
                    lines.push(Line::from(""));
                }
                let actions = connect_actions(setup);
                for (i, (text, action)) in actions.iter().enumerate() {
                    if *action == Action::Bridges {
                        lines.push(Line::from(""));
                    }
                    lines.push(item(text.clone(), i == *cursor));
                }
                let hint = match actions[*cursor].1 {
                    Action::Timeout | Action::TorCache => "enter or left/right: change - esc: back",
                    _ => "enter: choose - esc: back",
                };
                if actions[*cursor].1 == Action::TorCache {
                    lines.push(Line::from(""));
                    lines.push(note("keeping it shortens the start, but leaves it on disk,"));
                    lines.push(note("showing that tor was used and roughly when."));
                }
                (session_title(setup), hint)
            }
            Screen::Bridges { setup, cursor } => {
                lines.push(note("bridges help reach tor where it is blocked."));
                if setup.profile.is_some() {
                    lines.push(note("saved with this profile."));
                } else {
                    lines.push(note("used for this session only."));
                }
                lines.push(Line::from(""));
                for (i, bridge) in setup.bridges.iter().enumerate() {
                    lines.push(item(shorten(bridge, 52), i == *cursor));
                }
                lines.push(item("+ add a bridge".into(), *cursor == setup.bridges.len()));
                let hint = if *cursor < setup.bridges.len() {
                    "a: add - d: delete - esc: back"
                } else {
                    "enter: add - esc: back"
                };
                (format!("{} - bridges", session_title(setup)), hint)
            }
            Screen::AddBridge { setup, input } => {
                lines.push(note("paste a bridge line, for example:"));
                lines.push(note("  192.0.2.1:443 4352E58420E68F5F40BF7C74FADDCCD9D1349413"));
                lines.push(note("obfs4, webtunnel and snowflake bridges need lyrebird."));
                lines.push(Line::from(""));
                lines.push(field("> ", input, false));
                (format!("{} - add bridge", session_title(setup)), "enter: add - esc: back")
            }
            Screen::Address { setup, input } => {
                lines.push(note("your peer's onion address:"));
                lines.push(field("> ", input, false));
                (session_title(setup), "enter: next - esc: back")
            }
            Screen::Password { setup, input, .. } => {
                lines.push(note("both sides must enter the same session password."));
                lines.push(Line::from(""));
                lines.push(field("session password: ", input, true));
                lines.push(Line::from(""));
                lines.push(note("leave it empty to chat without one; your peer"));
                lines.push(note("must then do the same."));
                (session_title(setup), "enter: start - esc: back")
            }
        };
        if let Some(ref e) = self.error {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(format!(" {}", e), Style::default().fg(Color::Red))));
        }
        lines.push(Line::from(""));
        lines.push(note(hint));

        let area = frame.area();
        let width = 64u16.min(area.width);
        let inner = width.saturating_sub(2).max(1) as usize;
        let rows: usize = lines.iter().map(|l| l.width().max(1).div_ceil(inner)).sum();
        let height = (rows as u16 + 2).min(area.height);
        let rect = Rect::new(
            area.x + (area.width - width) / 2,
            area.y + (area.height - height) / 2,
            width,
            height,
        );
        frame.render_widget(Clear, rect);
        let block = Block::default()
            .borders(Borders::ALL)
            .title(format!(" {} ", title))
            .border_style(Style::default().fg(Color::White));
        frame.render_widget(
            Paragraph::new(lines).block(block).wrap(Wrap { trim: false }),
            rect,
        );
    }
}

fn session_title<S>(setup: &Setup<S>) -> String {
    match setup.profile {
        Some(ref p) => format!("profile {}", p.name),
        None => "temporary session".to_string(),
    }
}

/// Shows the start screen until a session is chosen (Some) or the user
/// quits (None).
pub fn run<P: Profiles>(profiles: P) -> Result<Option<Start<P::Store>>, Box<dyn Error>> {
    let mut terminal = ratatui::init();
    let mut launcher = Launcher::new(profiles);
    let result = event_loop(&mut terminal, &mut launcher);
    ratatui::restore();
    result
}

fn event_loop<P: Profiles>(
    terminal: &mut DefaultTerminal,
    launcher: &mut Launcher<P>,
) -> Result<Option<Start<P::Store>>, Box<dyn Error>> {
    loop {
        terminal.draw(|f| launcher.draw(f))?;
        if let Event::Key(key) = crossterm::event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match launcher.handle_key(key) {
                Step::Continue => {}
                Step::Quit => return Ok(None),
                Step::Start(start) => return Ok(Some(start)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const PEER: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
    const BRIDGE: &str = "192.0.2.1:443 4352E58420E68F5F40BF7C74FADDCCD9D1349413";

    /// Profiles in memory; every existing profile's passphrase is "secret",
    /// and it remembers PEER and BRIDGE.
    struct Fake {
        names: RefCell<Vec<String>>,
    }

    impl Profiles for Fake {
        type Store = String;
        fn list(&self) -> Vec<String> {
            let mut names = self.names.borrow().clone();
            names.sort();
            names
        }
        fn open(&self, name: &str, passphrase: &str) -> Result<(String, Saved), String> {
            if !self.names.borrow().iter().any(|n| n == name) {
                self.names.borrow_mut().push(name.to_string());
                return Ok((name.to_string(), Saved::default()));
            }
            if passphrase != "secret" {
                return Err("wrong passphrase".into());
            }
            let saved = Saved { peer: Some(PEER.into()), bridges: vec![BRIDGE.into()] };
            Ok((name.to_string(), saved))
        }
        fn delete(&self, name: &str) -> Result<(), String> {
            self.names.borrow_mut().retain(|n| n != name);
            Ok(())
        }
    }

    fn launcher(names: &[&str]) -> Launcher<Fake> {
        Launcher::new(Fake {
            names: RefCell::new(names.iter().map(|n| n.to_string()).collect()),
        })
    }

    fn press(l: &mut Launcher<Fake>, code: KeyCode) -> Step<String> {
        l.handle_key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    fn type_text(l: &mut Launcher<Fake>, text: &str) {
        for c in text.chars() {
            assert!(matches!(press(l, KeyCode::Char(c)), Step::Continue));
        }
    }

    fn clear(l: &mut Launcher<Fake>) {
        for _ in 0..80 {
            press(l, KeyCode::Backspace);
        }
    }

    fn start(step: Step<String>) -> Start<String> {
        match step {
            Step::Start(s) => s,
            _ => panic!("expected the session to start"),
        }
    }

    fn render(l: &Launcher<Fake>) -> String {
        let backend = ratatui::backend::TestBackend::new(80, 24);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal.draw(|f| l.draw(f)).unwrap();
        let buffer = terminal.backend().buffer();
        buffer.content().iter().map(|c| c.symbol()).collect()
    }

    /// Moves the connect menu's cursor to the item starting with `text`.
    fn select(l: &mut Launcher<Fake>, text: &str) {
        let Screen::Connect { ref setup, .. } = l.screen else {
            panic!("not on the connect menu");
        };
        let target = connect_actions(setup)
            .iter()
            .position(|(t, _)| t.starts_with(text))
            .unwrap_or_else(|| panic!("no item {:?}", text));
        for _ in 0..10 {
            press(l, KeyCode::Up);
        }
        for _ in 0..target {
            press(l, KeyCode::Down);
        }
    }

    fn temporary_session(l: &mut Launcher<Fake>) {
        for _ in 0..10 {
            press(l, KeyCode::Down);
        }
        press(l, KeyCode::Enter);
        assert!(matches!(l.screen, Screen::Connect { setup: Setup { profile: None, .. }, .. }));
    }

    #[test]
    fn temporary_listen_without_a_password() {
        let mut l = launcher(&[]);
        temporary_session(&mut l);
        select(&mut l, "listen");
        press(&mut l, KeyCode::Enter);
        let s = start(press(&mut l, KeyCode::Enter));
        assert_eq!(s.mode, Mode::Listen);
        assert!(s.profile.is_none());
        assert!(s.password.is_none());
        assert!(s.bridges.is_empty());
        assert_eq!(s.timeout_mins, 0);
        assert!(!s.keep_tor_cache);
    }

    #[test]
    fn temporary_sessions_can_keep_the_relay_list() {
        let mut l = launcher(&[]);
        temporary_session(&mut l);
        select(&mut l, "tor relay list");
        assert!(render(&l).contains("tor relay list: download each time"));
        press(&mut l, KeyCode::Enter);
        assert!(render(&l).contains("tor relay list: keep (faster start)"));
        select(&mut l, "listen");
        press(&mut l, KeyCode::Enter);
        assert!(start(press(&mut l, KeyCode::Enter)).keep_tor_cache);

        // profiles always keep it, so they have no such item
        let mut l = launcher(&["alice"]);
        press(&mut l, KeyCode::Enter);
        type_text(&mut l, "secret");
        press(&mut l, KeyCode::Enter);
        assert!(!render(&l).contains("tor relay list"));
    }

    #[test]
    fn temporary_connect_checks_the_address() {
        let mut l = launcher(&[]);
        temporary_session(&mut l);
        select(&mut l, "connect to an address");
        press(&mut l, KeyCode::Enter);
        type_text(&mut l, "abc.onion");
        press(&mut l, KeyCode::Enter);
        assert!(l.error.is_some());
        assert!(matches!(l.screen, Screen::Address { .. }));
        clear(&mut l);
        type_text(&mut l, &PEER.to_uppercase());
        press(&mut l, KeyCode::Enter);
        type_text(&mut l, "pw");
        let s = start(press(&mut l, KeyCode::Enter));
        assert_eq!(s.mode, Mode::Initiate(PEER.into()));
        assert_eq!(s.password.as_deref(), Some("pw"));
    }

    #[test]
    fn opening_a_profile_offers_its_last_peer_and_bridges() {
        let mut l = launcher(&["alice"]);
        press(&mut l, KeyCode::Enter);
        type_text(&mut l, "nope");
        press(&mut l, KeyCode::Enter);
        assert_eq!(l.error.as_deref(), Some("wrong passphrase"));
        assert!(matches!(l.screen, Screen::Unlock { ref input, .. } if input.is_empty()));
        type_text(&mut l, "secret");
        press(&mut l, KeyCode::Enter);
        let screen = render(&l);
        assert!(screen.contains("connect to pg6mmjiy...onion"));
        assert!(screen.contains("bridges: 1"));
        press(&mut l, KeyCode::Enter);
        type_text(&mut l, "pw");
        let s = start(press(&mut l, KeyCode::Enter));
        assert_eq!(s.mode, Mode::Initiate(PEER.into()));
        assert_eq!(s.bridges, vec![BRIDGE]);
        let profile = s.profile.unwrap();
        assert_eq!((profile.name.as_str(), profile.store.as_str()), ("alice", "alice"));
    }

    #[test]
    fn bridges_can_be_added_and_removed() {
        let mut l = launcher(&[]);
        temporary_session(&mut l);
        select(&mut l, "bridges");
        press(&mut l, KeyCode::Enter);
        assert!(render(&l).contains("used for this session only"));
        press(&mut l, KeyCode::Enter); // "+ add a bridge"
        type_text(&mut l, "1.2.3.4:443 AAAA");
        press(&mut l, KeyCode::Enter);
        assert!(l.error.as_deref().unwrap().starts_with("not a valid bridge line"));
        clear(&mut l);
        type_text(&mut l, BRIDGE);
        press(&mut l, KeyCode::Enter);
        press(&mut l, KeyCode::Char('a'));
        type_text(&mut l, BRIDGE);
        press(&mut l, KeyCode::Enter);
        assert!(l.error.as_deref().unwrap().contains("already"));
        press(&mut l, KeyCode::Esc);
        press(&mut l, KeyCode::Esc);
        assert!(render(&l).contains("bridges: 1"));

        // delete it again
        press(&mut l, KeyCode::Enter);
        press(&mut l, KeyCode::Up);
        press(&mut l, KeyCode::Char('d'));
        press(&mut l, KeyCode::Esc);
        assert!(render(&l).contains("bridges: none"));
    }

    #[test]
    fn the_session_timer_cycles_and_is_passed_on() {
        let mut l = launcher(&[]);
        temporary_session(&mut l);
        select(&mut l, "end session after");
        press(&mut l, KeyCode::Enter);
        press(&mut l, KeyCode::Right);
        assert!(render(&l).contains("end session after: 30 minutes"));
        press(&mut l, KeyCode::Left);
        press(&mut l, KeyCode::Left);
        press(&mut l, KeyCode::Left);
        assert!(render(&l).contains("end session after: 240 minutes"));
        press(&mut l, KeyCode::Right);
        press(&mut l, KeyCode::Right);
        select(&mut l, "listen");
        press(&mut l, KeyCode::Enter);
        let s = start(press(&mut l, KeyCode::Enter));
        assert_eq!(s.timeout_mins, 15);
    }

    #[test]
    fn creating_a_profile_checks_the_name_and_passphrase() {
        let mut l = launcher(&["alice"]);
        press(&mut l, KeyCode::Char('n'));
        type_text(&mut l, "../x");
        press(&mut l, KeyCode::Enter);
        assert!(l.error.is_some());
        clear(&mut l);
        type_text(&mut l, "alice");
        press(&mut l, KeyCode::Enter);
        assert!(l.error.as_deref().unwrap().contains("already"));
        clear(&mut l);
        type_text(&mut l, "bob");
        press(&mut l, KeyCode::Enter);
        press(&mut l, KeyCode::Enter);
        assert!(l.error.as_deref().unwrap().contains("empty"));
        type_text(&mut l, "one");
        press(&mut l, KeyCode::Enter);
        type_text(&mut l, "two");
        press(&mut l, KeyCode::Enter);
        assert!(l.error.as_deref().unwrap().contains("do not match"));
        assert!(matches!(l.screen, Screen::NewPassphrase { .. }));
        type_text(&mut l, "one");
        press(&mut l, KeyCode::Enter);
        type_text(&mut l, "one");
        press(&mut l, KeyCode::Enter);
        assert!(matches!(
            l.screen,
            Screen::Connect { setup: Setup { profile: Some(ref p), .. }, .. } if p.name == "bob"
        ));
        assert!(render(&l).contains("bridges: none"));
        assert_eq!(l.names, vec!["alice", "bob"]);
        assert_eq!(l.cursor, 1);
    }

    #[test]
    fn deleting_asks_first() {
        let mut l = launcher(&["alice", "work"]);
        press(&mut l, KeyCode::Down);
        press(&mut l, KeyCode::Char('d'));
        assert!(render(&l).contains("delete profile 'work'?"));
        press(&mut l, KeyCode::Char('n'));
        assert_eq!(l.names, vec!["alice", "work"]);
        press(&mut l, KeyCode::Char('d'));
        press(&mut l, KeyCode::Char('y'));
        assert_eq!(l.names, vec!["alice"]);
        // d does nothing on the "+ new profile" and temporary items
        press(&mut l, KeyCode::Down);
        press(&mut l, KeyCode::Char('d'));
        assert!(matches!(l.screen, Screen::Home));
    }

    #[test]
    fn keys_type_into_fields_instead_of_acting() {
        let mut l = launcher(&[]);
        press(&mut l, KeyCode::Char('n'));
        type_text(&mut l, "qndjk");
        assert!(matches!(l.screen, Screen::NewName { ref input } if input == "qndjk"));
        assert!(matches!(press(&mut l, KeyCode::Esc), Step::Continue));
        assert!(matches!(press(&mut l, KeyCode::Char('q')), Step::Quit));
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        press(&mut l, KeyCode::Char('n'));
        assert!(matches!(l.handle_key(ctrl_c), Step::Quit));
    }

    #[test]
    fn secrets_are_masked() {
        let mut l = launcher(&["alice"]);
        assert!(render(&l).contains("temporary session"));
        press(&mut l, KeyCode::Enter);
        type_text(&mut l, "hunter2");
        let screen = render(&l);
        assert!(!screen.contains("hunter2"));
        assert!(screen.contains("passphrase: *******"));
    }

    #[test]
    fn fits_a_small_terminal() {
        let mut l = launcher(&["alice", "bob", "carol"]);
        let backend = ratatui::backend::TestBackend::new(30, 8);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal.draw(|f| l.draw(f)).unwrap();
        press(&mut l, KeyCode::Char('n'));
        terminal.draw(|f| l.draw(f)).unwrap();
    }
}
