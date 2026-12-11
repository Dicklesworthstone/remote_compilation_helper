fn main() {
    println!("cargo:rustc-check-cfg=cfg(rch_hook_frontend)");
    // Explicit --all-targets test selection overrides the binary's test=false.
    // The path-shared configuration loader has a CLI-specific test module
    // (including `rch config set`), which remains fully tested by package rch.
    // This package tests the same production loader through its real frontend
    // subprocess instead; only that duplicate CLI test module is excluded.
    println!("cargo:rustc-cfg=rch_hook_frontend");
}
