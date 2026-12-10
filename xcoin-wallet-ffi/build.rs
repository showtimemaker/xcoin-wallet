use std::path::{Path, PathBuf};

fn pq_sources(dir: &Path) -> Vec<PathBuf> {
    let mut sources = std::fs::read_dir(dir)
        .expect("PQClean source directory must exist")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "c"))
        .collect::<Vec<_>>();
    sources.sort();
    sources
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let manifest_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest_dir.join("..");
    let pq = root.join("pqcrypto");

    println!("cargo:rerun-if-changed={}", pq.display());
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir.join("randombytes.c").display()
    );

    let mut ml_dsa = cc::Build::new();
    ml_dsa
        .include(pq.join("common"))
        .include(pq.join("ml-dsa-65"))
        .warnings(false)
        .flag_if_supported("-std=c11");
    for source in pq_sources(&pq.join("ml-dsa-65")) {
        ml_dsa.file(&source);
        println!("cargo:rerun-if-changed={}", source.display());
    }
    ml_dsa.compile("xcoin_mldsa65");

    let mut slh_dsa = cc::Build::new();
    slh_dsa
        .include(pq.join("common"))
        .include(pq.join("slh-dsa-sha2-128s"))
        .warnings(false)
        .flag_if_supported("-std=c11");
    for source in pq_sources(&pq.join("slh-dsa-sha2-128s")) {
        slh_dsa.file(&source);
        println!("cargo:rerun-if-changed={}", source.display());
    }
    slh_dsa.compile("xcoin_slhdsa128s");

    let mut common = cc::Build::new();
    common
        .include(pq.join("common"))
        .warnings(false)
        .flag_if_supported("-std=c11");
    common.file(pq.join("common/cleanse.c"));
    common.file(pq.join("common/fips202.c"));
    common.file(pq.join("common/randombytes.c"));
    common.file(pq.join("common/sha2.c"));
    common.compile("xcoin_pqclean_common");

    // randombytes.c uses BCryptGenRandom on Windows, which lives in bcrypt.
    if std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() == "windows" {
        println!("cargo:rustc-link-lib=bcrypt");
    }
}
