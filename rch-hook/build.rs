fn main() {
    println!("cargo:rustc-check-cfg=cfg(rch_hook_frontend)");
    // Explicit --all-targets test selection overrides the binary's test=false.
    // The path-shared configuration loader has a CLI-specific test module
    // (including `rch config set`), which remains fully tested by package rch.
    // This package tests the same production loader through its real frontend
    // subprocess instead; only that duplicate CLI test module is excluded.
    println!("cargo:rustc-cfg=rch_hook_frontend");
    // A `--workspace` build (dsr's release builds) unifies in rch-common's
    // default features, whose crates link Apple frameworks. dyld then loads
    // them on every hook start (~0.7 ms, bd-62rzs). Drop the dylibs that no
    // symbol in this binary uses.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-link-arg-bins=-Wl,-dead_strip_dylibs");
    }
}
