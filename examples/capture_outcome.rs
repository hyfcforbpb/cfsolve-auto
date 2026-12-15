use cfsolve::capture::Recording;
use cfsolve::stage2::analysis::ProgramOutcome;

fn main() -> anyhow::Result<()> {
    let input = std::env::args()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: capture_outcome <capture-dir>"))?;
    let recording = Recording::read(std::path::Path::new(&input))?;
    for (name, session) in recording.sessions() {
        let source = session.source()?;
        let programs = session.programs()?;
        println!("session {name} programs={}", programs.len());
        for (index, program) in programs.iter().enumerate() {
            let listing = source.disassemble(program)?;
            println!("{}: {}", index + 1, ProgramOutcome::of(&listing));
        }
    }
    Ok(())
}
