//! Messages from starting up: bootstrapping Tor, publishing the address,
//! connecting. Started from the command line they are printed as before.
//! Started from the start screen they are shown on a screen of their own,
//! until the chat takes over the terminal.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crossterm::event::{Event, EventStream, KeyCode, KeyEventKind, KeyModifiers};
use futures::StreamExt;
use ratatui::{
    Frame,
    layout::Rect,
    style::{Color, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
};

#[derive(Default)]
struct Log {
    title: String,
    address: Option<String>,
    lines: Vec<String>,
}

/// Some while the screen is in use; messages are collected here instead of
/// printed, even while the chat has the terminal.
static LOG: Mutex<Option<Log>> = Mutex::new(None);
static SCREEN: Mutex<Option<tokio::task::JoinHandle<()>>> = Mutex::new(None);
static STOP: AtomicBool = AtomicBool::new(false);

fn add(line: String, to_stderr: bool) {
    let mut log = LOG.lock().unwrap();
    match log.as_mut() {
        Some(log) => log.lines.push(line),
        None if to_stderr => eprintln!("{}", line),
        None => println!("{}", line),
    }
}

pub fn say(line: impl Into<String>) {
    add(line.into(), false);
}

pub fn warn(line: impl Into<String>) {
    add(line.into(), true);
}

/// The listener's onion address, shown at the top of the screen.
pub fn show_address(addr: &str) {
    let mut log = LOG.lock().unwrap();
    match log.as_mut() {
        Some(log) => log.address = Some(addr.to_string()),
        None => println!("your address: {}", addr),
    }
}

/// Switches from printing to the screen.
pub fn start_screen(title: &str) {
    LOG.lock().unwrap().get_or_insert_with(Log::default).title = title.to_string();
    spawn_screen();
}

/// Shows the screen again after a chat, if it was in use before.
pub fn resume_screen() {
    if LOG.lock().unwrap().is_some() {
        spawn_screen();
    }
}

fn spawn_screen() {
    let mut screen = SCREEN.lock().unwrap();
    if screen.is_none() {
        STOP.store(false, Ordering::SeqCst);
        *screen = Some(tokio::spawn(screen_task()));
    }
}

/// Hands the terminal back, for the chat. Messages are still collected.
pub async fn pause_screen() {
    let task = SCREEN.lock().unwrap().take();
    if let Some(task) = task {
        STOP.store(true, Ordering::SeqCst);
        let _ = task.await;
    }
}

/// Closes the screen for good. With print_log, the messages are printed,
/// so a failure stays readable after the program exits.
pub async fn close(print_log: bool) {
    pause_screen().await;
    if let Some(log) = LOG.lock().unwrap().take() {
        if print_log {
            if let Some(addr) = log.address {
                println!("your address: {}", addr);
            }
            for line in log.lines {
                println!("{}", line);
            }
        }
    }
}

async fn screen_task() {
    let mut terminal = ratatui::init();
    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    let started = Instant::now();
    while !STOP.load(Ordering::SeqCst) {
        if let Some(log) = LOG.lock().unwrap().as_ref() {
            let _ = terminal.draw(|f| draw(f, log, started.elapsed()));
        }
        tokio::select! {
            _ = tick.tick() => {}
            event = events.next() => {
                if let Some(Ok(Event::Key(key))) = event {
                    let quit = key.kind == KeyEventKind::Press
                        && (matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)
                            || (key.modifiers.contains(KeyModifiers::CONTROL)
                                && key.code == KeyCode::Char('c')));
                    if quit {
                        ratatui::restore();
                        crate::quit_before_chat();
                    }
                }
            }
        }
    }
    ratatui::restore();
}

fn draw(frame: &mut Frame, log: &Log, elapsed: Duration) {
    let dim = Style::default().fg(Color::DarkGray);
    let mut header = vec![Line::from("")];
    if let Some(ref addr) = log.address {
        header.push(Line::from(Span::styled(" your address, give it to your peer:", dim)));
        header.push(Line::from(format!(" {}", addr)));
        header.push(Line::from(""));
    }
    let footer = vec![Line::from(""), Line::from(Span::styled(" q: quit", dim))];

    let area = frame.area();
    let width = 72u16.min(area.width);
    let height = 20u16.min(area.height);
    let inner = width.saturating_sub(2).max(1) as usize;
    let rows = |lines: &[Line]| -> usize { lines.iter().map(|l| l.width().max(1).div_ceil(inner)).sum() };

    // Newest messages at the bottom; older ones scroll off the top.
    let messages: Vec<Line> = log.lines.iter().map(|l| Line::from(format!(" {}", l))).collect();
    let room = (height as usize).saturating_sub(2 + rows(&header) + rows(&footer));
    let scroll = rows(&messages).saturating_sub(room);

    let rect = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    frame.render_widget(Clear, rect);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" {} - {}s ", log.title, elapsed.as_secs()))
        .border_style(Style::default().fg(Color::White));
    let inner_rect = block.inner(rect);
    frame.render_widget(block, rect);

    // The address stays put at the top; messages scroll beneath it.
    let header_rows = rows(&header) as u16;
    let body = Rect {
        y: inner_rect.y + header_rows.min(inner_rect.height),
        height: inner_rect.height.saturating_sub(header_rows + rows(&footer) as u16),
        ..inner_rect
    };
    let foot = Rect {
        y: (inner_rect.y + inner_rect.height).saturating_sub(rows(&footer) as u16).max(inner_rect.y),
        height: (rows(&footer) as u16).min(inner_rect.height),
        ..inner_rect
    };
    frame.render_widget(Paragraph::new(header).wrap(Wrap { trim: false }), inner_rect);
    frame.render_widget(
        Paragraph::new(messages)
            .wrap(Wrap { trim: false })
            .scroll((scroll as u16, 0)),
        body,
    );
    frame.render_widget(Paragraph::new(footer), foot);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(log: &Log, width: u16, height: u16) -> Vec<String> {
        let backend = ratatui::backend::TestBackend::new(width, height);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, log, Duration::from_secs(12))).unwrap();
        let buffer = terminal.backend().buffer().clone();
        (0..height)
            .map(|y| (0..width).map(|x| buffer[(x, y)].symbol().to_string()).collect())
            .collect()
    }

    const ADDR: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

    #[test]
    fn shows_the_whole_address_and_the_newest_messages() {
        let log = Log {
            title: "profile alice".into(),
            address: Some(ADDR.into()),
            lines: (1..=40).map(|i| format!("message {}", i)).collect(),
        };
        let screen = render(&log, 80, 24);
        let text = screen.join("\n");
        assert!(screen.iter().any(|row| row.contains(ADDR)), "{}", text);
        assert!(text.contains("profile alice - 12s"));
        assert!(text.contains("message 40"));
        assert!(!text.contains("message 1 "));
        assert!(text.contains("q: quit"));
        // the address is above the messages
        let addr_row = screen.iter().position(|r| r.contains(ADDR)).unwrap();
        let msg_row = screen.iter().position(|r| r.contains("message 40")).unwrap();
        assert!(addr_row < msg_row);
    }

    #[test]
    fn fits_small_terminals() {
        let log = Log {
            title: "temporary session".into(),
            address: Some(ADDR.into()),
            lines: vec!["a long message ".repeat(20)],
        };
        render(&log, 20, 5);
        render(&log, 1, 1);
    }
}
