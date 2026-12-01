fn main() {
    // `orchard-service` links WinFsp through orchardfs-winmount. WinFsp's DLL
    // is not on PATH, so it must be delay-loaded: winmount loads it from the
    // WinFsp install folder on the first mount. This also applies to the
    // test binaries of this package.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winfsp::build::winfsp_link_delayload();
    }
}
