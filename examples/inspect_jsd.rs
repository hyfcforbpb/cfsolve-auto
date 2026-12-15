use cfsolve::Browser;
use std::path::PathBuf;
use url::Url;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let profile = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: inspect_jsd <profile.json> <url> <output-dir>"))?;
    let url = Url::parse(&args.next().ok_or_else(|| anyhow::anyhow!("missing URL"))?)?;
    let output = PathBuf::from(
        args.next()
            .ok_or_else(|| anyhow::anyhow!("missing output directory"))?,
    );
    std::fs::create_dir_all(&output)?;
    let browser = Browser::read(profile)?;
    let client = browser.inspection_client()?;
    let document = cfsolve::session::inspect_page(&client, &url).await?;
    let result = serde_json::json!({
        "status": document.status.as_u16(),
        "url": document.url.as_str(),
        "length": document.html.len(),
        "has_params": document.html.contains("__CF$cv$params"),
        "has_jsd": document.html.contains("/cdn-cgi/challenge-platform/scripts/jsd/"),
        "has_turnstile": document.html.contains("cf-turnstile"),
        "has_challenge": document.html.contains("Just a moment") || document.html.contains("cf-chl"),
    });
    std::fs::write(
        output.join("page-inspect.json"),
        serde_json::to_vec_pretty(&result)?,
    )?;
    std::fs::write(output.join("page-raw.html"), &document.html)?;
    let bootstrap = cfsolve::jsd::Bootstrap::parse(
        &document.html,
        &document.url,
        std::time::SystemTime::now(),
    )?;
    let source =
        cfsolve::http::fetch_jsd_script(&client, &bootstrap.script_url, &document.url).await?;
    std::fs::write(output.join("main-current.js"), &source)?;
    println!("{result}");
    Ok(())
}
