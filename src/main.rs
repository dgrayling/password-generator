use clap::{Args, Parser, Subcommand};
use password_generator::{
    DEFAULT_LENGTH, MAX_WORDS, MIN_WORDS, Options, PhraseOptions, generate, generate_phrase,
};
use std::process::ExitCode;

/// Generate secure passwords containing uppercase, lowercase, digits and symbols.
///
/// Runs in `phrase` mode when no mode is given. Every mode rejects passwords
/// containing obvious sequences (abc, 321, qwe, aaa, ...).
#[derive(Parser)]
#[command(version, about, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    mode: Option<Mode>,

    #[command(flatten)]
    phrase: PhraseArgs,
}

#[derive(Subcommand)]
enum Mode {
    /// Random characters, e.g. `F/z8[T&rn_Ad$s+#`
    #[command(visible_alias = "chars")]
    Random(RandomArgs),
    /// Memorable words with random capitals, digits and symbols, e.g. `maRble7tuLip#Orbit=3vapor` (default)
    #[command(visible_aliases = ["passphrase", "words"])]
    Phrase(PhraseArgs),
    /// Letters and digits only, starting with a letter, for validators that reject symbols, e.g. `Hx7kQm2rTzW9vNcb`
    #[command(visible_aliases = ["compat", "conservative"])]
    Plain(PlainArgs),
}

#[derive(Args)]
struct PlainArgs {
    /// Password length (minimum 8)
    #[arg(short, long, default_value_t = DEFAULT_LENGTH)]
    length: usize,

    /// Number of passwords to generate
    #[arg(short, long, default_value_t = 1)]
    count: usize,
}

#[derive(Args)]
struct RandomArgs {
    /// Password length (minimum 12)
    #[arg(short, long, default_value_t = DEFAULT_LENGTH)]
    length: usize,

    /// Number of passwords to generate
    #[arg(short, long, default_value_t = 1)]
    count: usize,

    /// Don't include symbols
    #[arg(long)]
    no_symbols: bool,

    /// Exclude easily confused characters (0 O o 1 l I |)
    #[arg(long)]
    no_ambiguous: bool,
}

#[derive(Args)]
struct PhraseArgs {
    /// Exact number of words (default: 4 or 5 at random)
    #[arg(short, long, value_parser = clap::value_parser!(u8).range(MIN_WORDS as i64..=MAX_WORDS as i64))]
    words: Option<u8>,

    /// Maximum length in characters, including separators (minimum 15)
    #[arg(short = 'l', long)]
    max_length: Option<usize>,

    /// Number of passphrases to generate
    #[arg(short, long, default_value_t = 1)]
    count: usize,
}

fn run(
    count: usize,
    mut f: impl FnMut() -> Result<String, Box<dyn std::error::Error>>,
) -> ExitCode {
    for _ in 0..count {
        match f() {
            Ok(pw) => println!("{pw}"),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.mode.unwrap_or(Mode::Phrase(cli.phrase)) {
        Mode::Random(args) => {
            let opts = Options {
                length: args.length,
                symbols: !args.no_symbols,
                exclude_ambiguous: args.no_ambiguous,
                ..Options::default()
            };
            run(args.count, || Ok(generate(&opts)?))
        }
        Mode::Plain(args) => {
            let opts = Options::plain(args.length);
            run(args.count, || Ok(generate(&opts)?))
        }
        Mode::Phrase(args) => {
            let opts = PhraseOptions {
                words: args.words.map(usize::from),
                max_length: args.max_length,
            };
            run(args.count, || Ok(generate_phrase(&opts)?))
        }
    }
}
