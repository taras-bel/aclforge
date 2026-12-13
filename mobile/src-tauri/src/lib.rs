//! AclForge mobile shell: Tauri commands that launch the AclForge engine.

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobConfig {
    pub file: String,
    pub start: String,
    pub target: String,
    pub from_type: String,
    pub to_type: String,
    pub algorithm: String,
    pub host: String,
    pub port: u16,
    pub ssl: bool,
    pub starttls: bool,
    pub insecure: bool,
    pub ntlm: bool,
    pub hash: String,
    pub kerberos: bool,
    pub user: String,
    pub pass: String,
    pub source_user: String,
    pub source_password: String,
    pub base_dn: String,
    pub state: String,
    pub new_password: String,
    pub execute: bool,
    pub dry_run: bool,
    pub verbose: bool,
}

#[derive(Clone, Serialize)]
pub struct LineEvent {
    pub line: String,
    pub kind: String,
}

#[derive(Default)]
pub struct JobState {
    child: Arc<Mutex<Option<Child>>>,
    running: Arc<AtomicBool>,
}

fn engine_path(app: &AppHandle) -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("ACLFORGE_BIN") {
        return Some(std::path::PathBuf::from(p));
    }
    let exe_name = if cfg!(windows) { "aclforge.exe" } else { "aclforge" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for cand in [dir.join(exe_name), dir.join("resources").join(exe_name)] {
                if cand.exists() {
                    return Some(cand);
                }
            }
        }
    }
    if let Ok(res) = app.path().resource_dir() {
        let cand = res.join(exe_name);
        if cand.exists() {
            return Some(cand);
        }
    }
    None
}

fn build_args(cfg: &JobConfig) -> Vec<String> {
    let mut a = Vec::new();
    if !cfg.file.is_empty() {
        a.push("-f".into());
        a.push(cfg.file.clone());
    }
    if !cfg.start.is_empty() {
        a.push("-s".into());
        a.push(cfg.start.clone());
    }
    if !cfg.target.is_empty() {
        a.push("-d".into());
        a.push(cfg.target.clone());
    }
    if !cfg.from_type.is_empty() {
        a.push("--from-type".into());
        a.push(cfg.from_type.clone());
    }
    if !cfg.to_type.is_empty() {
        a.push("--to-type".into());
        a.push(cfg.to_type.clone());
    }
    if !cfg.algorithm.is_empty() {
        a.push("-a".into());
        a.push(cfg.algorithm.clone());
    }
    if !cfg.host.is_empty() {
        a.push("--host".into());
        a.push(cfg.host.clone());
        a.push("--port".into());
        a.push(cfg.port.max(1).to_string());
    }
    if cfg.ssl {
        a.push("--ssl".into());
    }
    if cfg.starttls {
        a.push("--starttls".into());
    }
    if cfg.insecure {
        a.push("--insecure".into());
    }
    if cfg.ntlm {
        a.push("--ntlm".into());
    }
    if !cfg.hash.is_empty() {
        a.push("--hash".into());
        a.push(cfg.hash.clone());
    }
    if cfg.kerberos {
        a.push("--kerberos".into());
    }
    if !cfg.user.is_empty() {
        a.push("-u".into());
        a.push(cfg.user.clone());
    }
    if !cfg.pass.is_empty() {
        a.push("-p".into());
        a.push(cfg.pass.clone());
    }
    if !cfg.source_user.is_empty() {
        a.push("--source-user".into());
        a.push(cfg.source_user.clone());
    }
    if !cfg.source_password.is_empty() {
        a.push("--source-password".into());
        a.push(cfg.source_password.clone());
    }
    if !cfg.base_dn.is_empty() {
        a.push("--base-dn".into());
        a.push(cfg.base_dn.clone());
    }
    if !cfg.state.is_empty() {
        a.push("--state".into());
        a.push(cfg.state.clone());
    }
    if !cfg.new_password.is_empty() {
        a.push("--new-password".into());
        a.push(cfg.new_password.clone());
    }
    if cfg.execute {
        a.push("--execute".into());
    }
    if cfg.dry_run {
        a.push("--dry-run".into());
    }
    if cfg.verbose {
        a.push("-v".into());
    }
    a
}

fn spawn_engine(app: &AppHandle, cfg: &JobConfig) -> Result<Child, String> {
    let bin = engine_path(app).ok_or_else(|| {
        "AclForge engine binary not found (set ACLFORGE_BIN or bundle it)".to_string()
    })?;
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Command::new(&bin)
        .args(build_args(cfg))
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", bin.display()))
}

fn spawn_reader<R: std::io::Read + Send + 'static>(app: AppHandle, stream: R, kind: &'static str) {
    std::thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.lines().map_while(Result::ok) {
            let _ = app.emit("job-line", LineEvent { line, kind: kind.to_string() });
        }
    });
}

#[tauri::command]
async fn start_job(app: AppHandle, state: State<'_, JobState>, cfg: JobConfig) -> Result<(), String> {
    if state.running.swap(true, Ordering::SeqCst) {
        return Err("a job is already running".to_string());
    }
    let mut child = match spawn_engine(&app, &cfg) {
        Ok(c) => c,
        Err(e) => {
            state.running.store(false, Ordering::SeqCst);
            return Err(e);
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let child_slot = state.child.clone();
    if let Ok(mut slot) = child_slot.lock() {
        *slot = Some(child);
    }
    if let Some(out) = stdout {
        spawn_reader(app.clone(), out, "out");
    }
    if let Some(err) = stderr {
        spawn_reader(app.clone(), err, "err");
    }

    let running = state.running.clone();
    let waiter_slot = state.child.clone();
    let app2 = app.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_millis(200));
        let mut guard = match waiter_slot.lock() {
            Ok(g) => g,
            Err(_) => break,
        };
        match guard.as_mut() {
            Some(c) => match c.try_wait() {
                Ok(Some(status)) => {
                    *guard = None;
                    running.store(false, Ordering::SeqCst);
                    let msg = if status.success() {
                        String::new()
                    } else {
                        format!("exit code {:?}", status.code())
                    };
                    let _ = app2.emit("job-finished", msg);
                    break;
                }
                Ok(None) => {}
                Err(_) => {
                    *guard = None;
                    running.store(false, Ordering::SeqCst);
                    break;
                }
            },
            None => break,
        }
    });
    Ok(())
}

#[tauri::command]
fn stop_job(state: State<'_, JobState>) -> Result<(), String> {
    if let Ok(mut guard) = state.child.lock() {
        if let Some(child) = guard.as_mut() {
            let _ = child.kill();
        }
    }
    Ok(())
}

#[tauri::command]
fn export_log(app: AppHandle, text: String) -> Result<String, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = dir.join(format!("aclforge-log-{}.txt", ts));
    std::fs::write(&path, text).map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}

#[tauri::command]
fn read_state(app: AppHandle, path: String) -> Result<String, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let p = std::path::PathBuf::from(&path);
    let full = if p.is_absolute() { p } else { dir.join(p) };
    std::fs::read_to_string(&full).map_err(|e| format!("{}: {e}", full.display()))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .manage(JobState::default())
        .invoke_handler(tauri::generate_handler![start_job, stop_job, export_log, read_state])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("aclforge-mobile: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> JobConfig {
        JobConfig {
            file: "bh.json".into(),
            start: "alice@test.local".into(),
            target: "DOMAIN ADMINS@TEST.LOCAL".into(),
            from_type: String::new(),
            to_type: String::new(),
            algorithm: "dijkstra".into(),
            host: "127.0.0.1".into(),
            port: 1389,
            ssl: false,
            starttls: false,
            insecure: false,
            ntlm: true,
            hash: String::new(),
            kerberos: false,
            user: "alice".into(),
            pass: "Passw0rd".into(),
            source_user: "alice".into(),
            source_password: "Passw0rd".into(),
            base_dn: "DC=TEST,DC=LOCAL".into(),
            state: "s.json".into(),
            new_password: "N3w!".into(),
            execute: true,
            dry_run: false,
            verbose: true,
        }
    }

    #[test]
    fn args_reflect_options() {
        let a = build_args(&base()).join(" ");
        assert_eq!(
            a,
            "-f bh.json -s alice@test.local -d DOMAIN ADMINS@TEST.LOCAL -a dijkstra --host 127.0.0.1 --port 1389 --ntlm -u alice -p Passw0rd --source-user alice --source-password Passw0rd --base-dn DC=TEST,DC=LOCAL --state s.json --new-password N3w! --execute -v"
        );
    }

    #[test]
    fn dry_run_omits_execute() {
        let mut cfg = base();
        cfg.execute = false;
        cfg.dry_run = true;
        cfg.ssl = true;
        cfg.starttls = false;
        let a = build_args(&cfg).join(" ");
        assert!(a.contains("--dry-run"));
        assert!(!a.contains("--execute"));
        assert!(a.contains("--ssl"));
    }
}
