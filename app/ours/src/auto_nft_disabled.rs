//! `auto_nft` without the feature: a configuration that asks for it fails.

use ours_api::config::Config;
use ours_kernel::Instance;

const MISSING: &str = "auto_nft is not built in (feature `auto-nft`)";

fn asks(options: &Config) -> bool {
    options.inbounds.iter().any(|(_, blocks)| {
        matches!(blocks.canonical_of("tproxy"), Some(ours_json::Value::Object(members)) if members.iter().any(|member| member.key == "auto_nft"))
    })
}

pub fn check(options: &Config) -> Result<(), String> {
    if asks(options) {
        return Err(MISSING.to_string());
    }
    Ok(())
}

pub fn prepare(options: &Config, instance: &Instance) -> Result<(), String> {
    check(options)?;
    instance.own_mark().set(crate::tun_own_mark(options));
    Ok(())
}

pub struct AutoNft;

impl AutoNft {
    pub fn new() -> AutoNft {
        AutoNft
    }

    pub fn sync(&self, options: &Config, instance: &Instance) -> Result<(), String> {
        prepare(options, instance)
    }

    pub fn resync(&self, _instance: &Instance) -> Result<(), String> {
        Ok(())
    }

    pub fn close(&self) -> Result<(), String> {
        Ok(())
    }
}
