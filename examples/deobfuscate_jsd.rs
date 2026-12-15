fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let input = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: deobfuscate_jsd <input.js> <output.js>"))?;
    let output = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing output path"))?;
    let source = std::fs::read_to_string(input)?;
    let result = cfsolve::deobfuscate(source)?;
    std::fs::write(output, &result.text)?;
    println!(
        "deobfuscated={} unconverged={}",
        result.text.len(),
        result.unconverged.is_some()
    );
    Ok(())
}
