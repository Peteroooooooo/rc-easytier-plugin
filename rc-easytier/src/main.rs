use anyhow::{Result, anyhow};
use rc_easytier::{Config, Engine};
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};
// EasyTier can print diagnostics to stdout. Reserve a separate handle for
// protocol replies before starting any of its threads.
#[cfg(windows)]
fn reply_pipe() -> io::Result<std::fs::File> {
    use std::os::windows::io::{AsHandle, AsRawHandle};
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetStdHandle(which: u32, handle: std::os::windows::io::RawHandle) -> i32;
    }
    let pipe = io::stdout().as_handle().try_clone_to_owned()?;
    if unsafe { SetStdHandle(-11i32 as u32, io::stderr().as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(std::fs::File::from(pipe))
}
#[cfg(unix)]
fn reply_pipe() -> io::Result<std::fs::File> {
    use std::os::unix::io::FromRawFd;
    unsafe extern "C" {
        fn dup(oldfd: i32) -> i32;
        fn dup2(oldfd: i32, newfd: i32) -> i32;
        fn close(fd: i32) -> i32;
    }
    let fd = unsafe { dup(1) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { dup2(2, 1) } < 0 {
        let err = io::Error::last_os_error();
        unsafe { close(fd) };
        return Err(err);
    }
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}
fn main() -> Result<()> {
    if std::env::args().skip(1).collect::<Vec<_>>() != ["--stdio"] {
        anyhow::bail!("expected --stdio")
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(std::thread::available_parallelism()?.get().clamp(2, 4))
        .enable_all()
        .build()?;
    let mut engine = Engine::default();
    let mut input = io::stdin().lock();
    #[cfg(any(windows, unix))]
    let mut output = reply_pipe()?;
    #[cfg(not(any(windows, unix)))]
    let mut output = io::stdout().lock();
    let result = (|| -> Result<()> {
        loop {
            let mut bytes = Vec::new();
            const MAX: u64 = 65536;
            if (&mut input).take(MAX + 1).read_until(b'\n', &mut bytes)? == 0 {
                break;
            }
            let req = if bytes.len() as u64 > MAX {
                if !bytes.ends_with(b"\n") {
                    input.skip_until(b'\n')?;
                }
                None
            } else {
                serde_json::from_slice::<Value>(&bytes).ok()
            };
            let id = req.as_ref().and_then(|r| r["id"].as_u64());
            let res = rt
                .block_on(async {
                    let req = req.ok_or_else(|| anyhow!("invalid request"))?;
                    let id = id.ok_or_else(|| anyhow!("invalid id"))?;
                    Ok::<_, anyhow::Error>(match req["cmd"].as_str() {
                        Some("start") => {
                            let c: Config = serde_json::from_value(req["config"].clone())?;
                            engine.start(c).await?;
                            json!({"id":id,"ok":true})
                        }
                        Some("stop") => {
                            engine.stop().await?;
                            json!({"id":id,"ok":true})
                        }
                        Some("ensure_forward") => {
                            let port = engine
                                .ensure_forward(
                                    req["target_hostname"]
                                        .as_str()
                                        .ok_or_else(|| anyhow!("invalid target"))?,
                                )
                                .await?;
                            json!({"id":id,"ok":true,"port":port})
                        }
                        Some("status") => {
                            json!({"id":id,"ok":true,"status":engine.status().await?})
                        }
                        _ => anyhow::bail!("unknown command"),
                    })
                })
                .unwrap_or_else(|error| {
                    let message = format!("{error:#}");
                    eprintln!("rc-easytier request {id:?} failed: {message}");
                    json!({"id":id,"ok":false,"error":message})
                });
            writeln!(output, "{res}")?;
            output.flush()?;
        }
        Ok(())
    })();
    rt.block_on(engine.stop())?;
    result
}
