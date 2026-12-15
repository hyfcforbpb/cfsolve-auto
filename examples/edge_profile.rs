use cfsolve::capture::generate_profile;
use std::path::Path;

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let capture = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: edge_profile <capture-dir> <output-dir>"))?;
    let out = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing output directory"))?;
    let base: serde_json::Value =
        serde_json::from_str(include_str!("../profiles/chrome-149-linux.json"))?;
    let generated = generate_profile(Path::new(&capture), base, None)?;
    let out = Path::new(&out);
    std::fs::create_dir_all(out)?;
    generated.write(out.join("edge-158-windows.json"))?;
    println!(
        "generated Edge158/Windows profile with {} notes",
        generated.notes.len()
    );
    Ok(())
}
