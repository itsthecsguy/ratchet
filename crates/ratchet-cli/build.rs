fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Match Linux/macOS's 8 MiB main-thread stack on Windows (default is 1 MiB,
    // which unoptimized debug `clap::Parser::parse()` frames can exceed).
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            println!("cargo:rustc-link-arg-bins=/STACK:8388608");
        } else {
            println!("cargo:rustc-link-arg-bins=-Wl,--stack,8388608");
        }
    }
}
