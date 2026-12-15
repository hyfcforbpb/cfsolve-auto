//! Maintenance-only interoperability check for a captured JSD CleanFrame JSON.
//! Run with: cargo run --example jsd_clean_profile -- <profile.json> [inverse.json]

use std::{env, fs, path::Path};

use anyhow::{Context, Result, bail};
use cfsolve::jsd::CleanFrame;

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let input = args
        .next()
        .context("usage: jsd_clean_profile <profile.json> [inverse.json]")?;
    let output = args.next();
    if args.next().is_some() {
        bail!("usage: jsd_clean_profile <profile.json> [inverse.json]");
    }
    let bytes = fs::read(&input).context("reading clean-frame profile")?;
    let frame: CleanFrame = serde_json::from_slice(&bytes).context("deserializing CleanFrame")?;
    let inverse = frame.inverse_properties();
    let count = inverse.values().try_fold(0usize, |total, value| {
        value
            .as_array()
            .map(|paths| total + paths.len())
            .context("inverse entry is not an array")
    })?;
    if let Some(output) = output {
        let encoded = serde_json::to_vec_pretty(&inverse)?;
        fs::write(Path::new(&output), encoded).context("writing inverse map")?;
    }
    println!("{{\"clean_frame_deserialized\":true,\"inverse_property_paths\":{count}}}");
    Ok(())
}
