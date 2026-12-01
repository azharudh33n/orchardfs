fn main() {
    // WinFsp is loaded on demand (delay-load), so binaries start and give a
    // clear error when WinFsp is not installed.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winfsp::build::winfsp_link_delayload();
    }
}
