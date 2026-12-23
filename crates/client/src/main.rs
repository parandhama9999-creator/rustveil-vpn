use anyhow::Result;
use rustveil_client::TunnelEngine;
use rustveil_protocol::config::ClientConfig;
use std::sync::Arc;
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let config_path =
        parse_flag(&args, "--config").unwrap_or_else(|| "config/profiles.json".to_string());
    let mut config = ClientConfig::load(&config_path)?;

    if let Some(profile_id) = parse_flag(&args, "--profile") {
        config.active_profile_id = profile_id;
    }
    if let Some(socks) = parse_flag(&args, "--socks") {
        config.local_socks_addr = socks;
    }
    if let Some(dns) = parse_flag(&args, "--dns") {
        config.local_dns_addr = Some(dns);
    }
    if let Some(web) = parse_flag(&args, "--web-ui") {
        config.web_ui_addr = Some(web);
    }
    if args.iter().any(|a| a == "--no-kill-switch") {
        config.kill_switch = false;
    }
    if args.iter().any(|a| a == "--no-doh") {
        config.doh_enabled = false;
    }

    let engine = TunnelEngine::new(config.clone())?;
    let status_engine = Arc::clone(&engine);
    let mut status_shutdown = engine.subscribe_shutdown();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = status_shutdown.changed() => {
                    if *status_shutdown.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    let s = status_engine.stats.snapshot();
                    println!(
                        "[status] state={} profile={} rtt={}ms tx={}B rx={}B streams={}/{} doh={} ks_blocked={}",
                        s.state,
                        s.active_profile_id,
                        s.last_latency_ms,
                        s.tx_bytes,
                        s.rx_bytes,
                        s.active_streams,
                        s.total_streams,
                        s.doh_queries,
                        s.blocked_by_kill_switch
                    );
                }
            }
        }
    });

    let ctrl_engine = Arc::clone(&engine);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            println!("\n[rustveil-client] shutting down...");
            ctrl_engine.shutdown();
        }
    });

    println!(
        "[rustveil-client] SOCKS5={} DNS={:?} WebUI={:?} profile={} kill_switch={} doh={}",
        config.local_socks_addr,
        config.local_dns_addr,
        config.web_ui_addr,
        config.active_profile_id,
        config.kill_switch,
        config.doh_enabled
    );
    engine.run().await
}

fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}
