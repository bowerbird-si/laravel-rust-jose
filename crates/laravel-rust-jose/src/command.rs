use laravel::console::{Console, clap};
use std::io::Read;
use std::path::PathBuf;

macro_rules! command {
    ($name:ident,$action:ident,$signature:literal) => {
        #[derive(clap::Parser)]
        #[command(name=$signature,about="Manage JOSE keys")]
        pub(crate) struct $name {
            #[arg(long)]
            input: Option<PathBuf>,
            #[arg(long)]
            output: Option<PathBuf>,
            #[arg(long, default_value = "")]
            kid: String,
            #[arg(long, default_value = "")]
            alg: String,
            #[arg(long, default_value_t = 256)]
            bits: usize,
            #[arg(long)]
            count: Option<usize>,
            #[arg(long)]
            force: bool,
        }
        #[laravel::console::command]
        impl $name {
            async fn handle(self, console: &mut Console) -> laravel::Result<()> {
                let mut data = Vec::new();
                if let Some(path) = self.input {
                    std::fs::File::open(path)
                        .and_then(|f| f.take((1 << 20) + 1).read_to_end(&mut data))
                        .map_err(|_| laravel::abort_with(400, "Cannot read key file"))?;
                }
                let cmd = Options {
                    kid: &self.kid,
                    alg: &self.alg,
                    bits: self.bits,
                    count: self.count,
                    output: self.output.as_deref(),
                    force: self.force,
                };
                if let Some(s) = cmd
                    .run(Options::$action, &data)
                    .map_err(|_| laravel::abort_with(400, "Key operation failed"))?
                {
                    console.line(s)
                }
                Ok(())
            }
        }
    };
}
command!(Generate, generate, "jose:generate");
command!(GenerateSet, generate_set, "jose:generate-set");
command!(Load, load, "jose:load");
command!(Public, public, "jose:public");
command!(Rotate, rotate, "jose:rotate");
command!(Analyze, analyze, "jose:analyze");
command!(Thumbprint, thumbprint, "jose:thumbprint");

use super::{Error, Key, Result, Set, analyze_json};
use std::path::Path;
struct Options<'a> {
    kid: &'a str,
    alg: &'a str,
    bits: usize,
    count: Option<usize>,
    output: Option<&'a Path>,
    force: bool,
}
impl Options<'_> {
    fn run(&self, op: fn(&Self, &[u8]) -> Result<Option<String>>, data: &[u8]) -> Result<Option<String>> {
        if data.len() > 1 << 20 || !(1..=128).contains(&self.count.unwrap_or(1)) {
            return Err(Error::Size);
        }
        let result = op(self, data)?;
        if let (Some(path), Some(text)) = (self.output, &result) {
            let mut f =
                tempfile::NamedTempFile::new_in(path.parent().ok_or(Error::Key)?).map_err(|_| Error::Key)?;
            use std::io::Write;
            writeln!(f, "{text}").map_err(|_| Error::Key)?;
            if self.force {
                f.persist(path)
            } else {
                f.persist_noclobber(path)
            }
            .map_err(|_| Error::Key)?;
            return Ok(None);
        }
        Ok(result)
    }
    fn target(&self) -> Result<&Path> {
        self.output.ok_or(Error::Key)
    }
    fn new_key(&self, id: &str) -> Result<Key> {
        self.target()?;
        if self.kid.is_empty() {
            return Err(Error::Key);
        }
        Key::generate(id, self.alg, self.bits)
    }
    fn generate(&self, _: &[u8]) -> Result<Option<String>> {
        self.new_key(self.kid)?.save(self.target()?, self.force)?;
        Ok(None)
    }
    fn generate_set(&self, _: &[u8]) -> Result<Option<String>> {
        let mut set = Set::default();
        for i in 1..=self.count.unwrap_or(1) {
            let id = if self.count.unwrap_or(1) > 1 {
                format!("{}-{i}", self.kid)
            } else {
                self.kid.into()
            };
            set.0.push(self.new_key(&id)?)
        }
        set.save(self.target()?, self.force)?;
        Ok(None)
    }
    fn rotate(&self, data: &[u8]) -> Result<Option<String>> {
        let mut set = Set::import(data, self.alg)?;
        let keep = self.count.unwrap_or(set.0.len() + 1);
        if keep > 128 {
            return Err(Error::Count);
        }
        set.rotate(self.new_key(self.kid)?, keep)?;
        set.save(self.target()?, self.force)?;
        Ok(None)
    }
    fn load(&self, data: &[u8]) -> Result<Option<String>> {
        Key::parse_key(data, self.kid, self.alg)?.save(self.target()?, self.force)?;
        Ok(None)
    }
    fn public(&self, data: &[u8]) -> Result<Option<String>> {
        if let Ok(set) = Set::import(data, self.alg) {
            return Ok(Some(set.public_json()?));
        }
        Ok(Some(self.read(data)?.public_json()?))
    }
    fn read(&self, data: &[u8]) -> Result<Key> {
        Key::import(std::str::from_utf8(data).map_err(|_| Error::Key)?, self.alg)
    }
    fn thumbprint(&self, data: &[u8]) -> Result<Option<String>> {
        Ok(Some(
            serde_json::json!(self.read(data)?.thumbprint()?).to_string(),
        ))
    }
    fn analyze(&self, data: &[u8]) -> Result<Option<String>> {
        Ok(Some(
            analyze_json(std::str::from_utf8(data).map_err(|_| Error::Key)?)?.to_string(),
        ))
    }
}
