//! A standalone downstream application for the UCR-39 link check.

use rabs_cas::metadata_store::{
    FsqliteEngine, RabsMetadataStore, SCHEMA_VERSION, SqlBackend, SqlEngine, SqlMetadataStore,
    StoreError,
};
use std::path::Path;
use std::process::Command;

fn inspect(engine: impl SqlEngine, expected: SqlBackend) -> Result<(), StoreError> {
    let mut store = SqlMetadataStore::open(engine)?;
    let schema = store.schema_version()?;
    assert_eq!(store.backend(), expected);
    assert_eq!(schema, SCHEMA_VERSION);
    println!("backend={:?} schema={schema}", store.backend());
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    inspect(
        FsqliteEngine::open(Path::new(":memory:"))?,
        SqlBackend::FrankenSqlite,
    )?;
    #[cfg(feature = "reference")]
    inspect(
        rabs_cas::metadata_store::RusqliteEngine::open_in_memory()?,
        SqlBackend::Rusqlite,
    )?;

    // Inspect the exact binary running on the worker, even when Cargo's
    // target directory and the dispatcher's target directory differ.
    let output = Command::new("nm").arg(std::env::current_exe()?).output()?;
    if !output.status.success() {
        return Err(format!("nm failed: {}", String::from_utf8_lossy(&output.stderr)).into());
    }
    let symbols = String::from_utf8(output.stdout)?;
    let mut names = symbols
        .lines()
        .filter_map(|line| line.split_ascii_whitespace().next_back())
        .map(|name| name.strip_prefix('_').unwrap_or(name));
    if !names.clone().any(|name| name == "main") {
        return Err("nm could not find main, use an unstripped native build".into());
    }
    let sqlite = names.find(|name| name.starts_with("sqlite3_"));
    println!(
        "target={}-{} sqlite3_symbol={}",
        std::env::consts::ARCH,
        std::env::consts::OS,
        sqlite.unwrap_or("none")
    );
    assert_eq!(sqlite.is_some(), cfg!(feature = "reference"));
    Ok(())
}
