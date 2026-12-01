use std::fs;
use std::path::Path;

const MANIFESTS: &[&str] = &["allowlist.toml", "families.toml", "released-ids.toml"];

pub fn concatenate(directory: &Path) -> Result<String, String> {
    let mut files = Vec::new();
    for entry in fs::read_dir(directory).map_err(|_| "cannot read rules directory")? {
        let entry = entry.map_err(|_| "cannot read entry in rules directory")?;
        if entry.path().extension().is_none_or(|s| s != "toml") {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "rule filenames must be UTF-8")?;
        if !MANIFESTS.contains(&name.as_str()) {
            files.push(name);
        }
    }
    files.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let mut rules = Vec::new();
    for name in files {
        let text =
            fs::read_to_string(directory.join(&name)).map_err(|_| format!("cannot read {name}"))?;
        let mut document: toml::Table =
            toml::from_str(&text).map_err(|_| format!("invalid TOML in {name}"))?;
        match document.remove("rules") {
            Some(toml::Value::Array(entries)) => rules.extend(entries),
            Some(_) => return Err(format!("rules in {name} must be an array")),
            None => {}
        }
    }
    toml::to_string(&toml::Table::from_iter([(
        "rules".into(),
        toml::Value::Array(rules),
    )]))
    .map_err(|_| "cannot assemble rule catalog".into())
}

#[cfg(not(test))]
fn main() {
    println!("cargo:rerun-if-changed=rules");
    let catalog = concatenate(Path::new("rules")).unwrap_or_else(|error| panic!("{error}"));
    let destination =
        std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo provides OUT_DIR"));
    fs::write(destination.join("own-rules.toml"), catalog).expect("write rule catalog");
}
