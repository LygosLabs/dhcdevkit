#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail};
use std::{env, path::PathBuf};
use wasm_bindgen_cli_support::Bindgen;

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() != 3 {
        bail!("usage: hdk-wasm-bindgen <input.wasm> <out-dir> <out-name>");
    }
    let input = PathBuf::from(&args[0]);
    let out_dir = PathBuf::from(&args[1]);
    let out_name = &args[2];

    let mut bindgen = Bindgen::new();
    bindgen
        .input_path(&input)
        .web(true)?
        .typescript(true)
        .omit_default_module_path(false)
        .remove_name_section(true)
        .remove_producers_section(true)
        .out_name(out_name);

    bindgen.generate(&out_dir).with_context(|| {
        format!(
            "failed generating wasm-bindgen output in {}",
            out_dir.display()
        )
    })?;
    Ok(())
}
