#![forbid(unsafe_code)]

use std::io::{self, Read};
use std::process;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use uvrip_cli::protocol::CancelToken;

fn start_stdin_eof_watcher(cancel: &CancelToken) {
    let token = cancel.clone();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        let mut buf = [0u8; 64];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => {
                    token.cancel();
                    let _ = tx.send(());
                    break;
                }
                Ok(_) => {}
            }
        }
    });
    // Allow an already-closed stdin (e.g. /dev/null or closed pipe) to trigger immediately
    // before work starts, without stalling an open pipe.
    let _ = rx.recv_timeout(Duration::from_millis(10));
}

fn main() {
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    process::exit(uvrip_cli::run_process_os(
        &raw_args,
        start_stdin_eof_watcher,
    ));
}
