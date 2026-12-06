//! The classifier has two `cfg!(unix)` checks (Go build and `go test -c` output delivery). The hook always runs on a
//! Unix dispatcher (macOS or Linux), so the browser engine must answer as that hook would, not as a wasm32 target.
//! This sets `unix` for this crate only, and only in the packages that carry the classifier (classifier, hook);
//! dependencies keep the real target's cfgs. The other packages must not see `unix`: storm_control's callees keep
//! Unix-only file code behind `cfg(unix)`, so they build as plain wasm32. (Feature `hook` implies `classifier`.)
fn main() {
    if std::env::var_os("CARGO_FEATURE_CLASSIFIER").is_some() {
        println!("cargo:rustc-cfg=unix");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
