use crate::error::{AppError, AppResult};
use crate::scanner::target::is_allowed_target;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

pub const DEFAULT_TIMEOUT_SECS: u64 = 300;

/// Itne se bada output reject hoga.
const MAX_OUTPUT_BYTES: usize = 5 * 1024 * 1024;

/// Nmap ko chalane wala. Path aur timeout bahar se milte hain.
#[derive(Debug, Clone)]
pub struct NmapRunner {
    path: PathBuf,
    timeout: Duration,
}

impl NmapRunner {
    pub fn new(path: impl Into<PathBuf>, timeout: Duration) -> Self {
        NmapRunner {
            path: path.into(),
            timeout,
        }
    }

    /// Nmap ke arguments. Ye fixed aur safe hain: seedha connect scan (-sT),
    /// service version (-sV), normal speed (-T3), DNS lookup nahi (-n),
    /// host-discovery band (-Pn), sirf top 100 ports, aur XML output stdout par.
    /// Koi scripts, OS detection, ya aggressive mode nahi.
    pub fn build_args(target: IpAddr) -> Vec<String> {
        vec![
            "-sT".to_string(),
            "-sV".to_string(),
            "-T3".to_string(),
            "-n".to_string(),
            "-Pn".to_string(),
            "--top-ports".to_string(),
            "100".to_string(),
            "-oX".to_string(),
            "-".to_string(),
            target.to_string(),
        ]
    }

    /// Target ko scan karke Nmap ka XML output deta hai.
    pub async fn run(&self, target: IpAddr) -> AppResult<String> {
        // Pehle ki jaanch par bharosa nahi: yahan phir se check hota hai.
        if !is_allowed_target(target) {
            return Err(AppError::Forbidden(
                "only private and loopback addresses may be scanned".to_string(),
            ));
        }

        let args = Self::build_args(target);
        let xml = run_command(&self.path, &args, self.timeout).await?;

        if !xml.contains("<nmaprun") {
            tracing::warn!("scanner output did not look like nmap XML");
            return Err(AppError::Internal(
                "scanner did not return valid XML".to_string(),
            ));
        }

        Ok(xml)
    }
}

/// Ek program chalata hai (shell ke bina), timeout lagata hai, aur stdout deta hai.
async fn run_command(program: &Path, args: &[String], timeout: Duration) -> AppResult<String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Timeout par future gir jaata hai, aur ye process ko band kar deta hai.
        .kill_on_drop(true);

    let output = match tokio::time::timeout(timeout, command.output()).await {
        Err(_) => {
            return Err(AppError::Internal(format!(
                "scan timed out after {} seconds",
                timeout.as_secs()
            )));
        }
        Ok(Err(err)) => {
            tracing::error!("could not start the scanner: {}", err);
            return Err(AppError::Internal(
                "scanner could not be started".to_string(),
            ));
        }
        Ok(Ok(output)) => output,
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let short: String = stderr.chars().take(500).collect();
        tracing::warn!("scanner exited with {}: {}", output.status, short);
        return Err(AppError::Internal(
            "scanner exited with an error".to_string(),
        ));
    }

    if output.stdout.len() > MAX_OUTPUT_BYTES {
        return Err(AppError::Internal("scanner output too large".to_string()));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn localhost() -> IpAddr {
        "127.0.0.1".parse().unwrap()
    }

    #[test]
    fn build_args_uses_only_safe_options() {
        let args = NmapRunner::build_args(localhost());

        for wanted in ["-sT", "-sV", "-oX", "-Pn"] {
            assert!(args.iter().any(|a| a == wanted), "missing {}", wanted);
        }

        // Ye options kabhi nahi hone chahiye.
        for forbidden in ["-sS", "-sC", "-A", "-O", "-sU", "-p-", "-T4", "-T5"] {
            assert!(
                !args.iter().any(|a| a == forbidden),
                "{} must not be used",
                forbidden
            );
        }
        assert!(!args.iter().any(|a| a.starts_with("--script")));
    }

    #[test]
    fn build_args_ends_with_the_target() {
        let target: IpAddr = "192.168.56.101".parse().unwrap();
        let args = NmapRunner::build_args(target);

        assert_eq!(args.last().unwrap(), "192.168.56.101");
    }

    #[tokio::test]
    async fn refuses_public_target_before_starting_anything() {
        // Path jaan boojhkar galat hai: agar kuch chalta, to alag error aata.
        let runner = NmapRunner::new("this-is-never-started", Duration::from_secs(5));

        let result = runner.run("8.8.8.8".parse().unwrap()).await;

        assert!(matches!(result, Err(AppError::Forbidden(_))));
    }

    #[tokio::test]
    async fn missing_program_is_reported_as_internal_error() {
        let runner = NmapRunner::new("definitely-not-a-real-program-xyz", Duration::from_secs(5));

        let result = runner.run(localhost()).await;

        assert!(matches!(result, Err(AppError::Internal(_))));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn captures_stdout_of_a_successful_command() {
        let args = vec![
            "-NoProfile".to_string(),
            "-Command".to_string(),
            "Write-Output hello-from-test".to_string(),
        ];

        let out = run_command(Path::new("powershell"), &args, Duration::from_secs(30))
            .await
            .unwrap();

        assert!(out.contains("hello-from-test"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn failing_command_is_an_error() {
        let args = vec![
            "-NoProfile".to_string(),
            "-Command".to_string(),
            "exit 3".to_string(),
        ];

        let result = run_command(Path::new("powershell"), &args, Duration::from_secs(30)).await;

        assert!(matches!(result, Err(AppError::Internal(_))));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn slow_command_is_killed_after_timeout() {
        let args = vec![
            "-NoProfile".to_string(),
            "-Command".to_string(),
            "Start-Sleep -Seconds 30".to_string(),
        ];
        let started = Instant::now();

        let result = run_command(Path::new("powershell"), &args, Duration::from_millis(500)).await;

        assert!(matches!(result, Err(AppError::Internal(_))));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// Asli Nmap chalata hai. Aam `cargo test` mein skip hota hai.
    #[tokio::test]
    #[ignore]
    async fn real_nmap_scan_of_localhost() {
        let path = std::env::var("NMAP_PATH").expect("set NMAP_PATH first");
        let runner = NmapRunner::new(path, Duration::from_secs(120));

        let xml = runner.run(localhost()).await.unwrap();

        assert!(xml.contains("<nmaprun"));
        assert!(xml.contains("127.0.0.1"));
    }
}