fn main() -> anyhow::Result<()> {
    let input = std::env::args()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: analyze_jsd <main.js>"))?;
    let source = std::fs::read_to_string(input)?;
    let analysis = cfsolve::jsd::MainAnalysis::parse(&source)?;
    println!(
        "variant={} build={} version={} interval={} freshness={} timeout={}",
        analysis.variant,
        analysis.build,
        analysis.version,
        analysis.collection.minimum_interval_seconds,
        analysis.collection.freshness_seconds,
        analysis.collection.timeout_ms
    );
    Ok(())
}
