use laravel::console::{Console, clap};
use std::io::Read;
use std::path::PathBuf;

macro_rules! command {
    ($name:ident,$action:literal,$signature:literal) => {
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
            #[arg(long, default_value_t = 1)]
            count: usize,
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
                let cmd = super::KeyCommand {
                    kid: &self.kid,
                    alg: &self.alg,
                    bits: self.bits,
                    count: self.count,
                    output: self.output.as_deref(),
                    force: self.force,
                };
                if let Some(s) = cmd
                    .execute($action, &data)
                    .map_err(|_| laravel::abort_with(400, "Key operation failed"))?
                {
                    console.line(s)
                }
                Ok(())
            }
        }
    };
}
command!(Generate, "generate", "jose:generate");
command!(GenerateSet, "generate-set", "jose:generate-set");
command!(Load, "load", "jose:load");
command!(Public, "public", "jose:public");
command!(Rotate, "rotate", "jose:rotate");
command!(Analyze, "analyze", "jose:analyze");
command!(Thumbprint, "thumbprint", "jose:thumbprint");
