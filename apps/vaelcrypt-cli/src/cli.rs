//! `clap 4.6` command taxonomy, docopt-format usage strings, and examples.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::{Args, Command, CommandFactory, Parser, Subcommand, ValueEnum};

const ROOT_USAGE: &str = "\
  vcrypt encrypt [OPTIONS] (-r <RECIPIENT>... | -g <LIST>... | -p | --add-recovery-key | --recovery-key-file <FILE>) <INPUT>
  vcrypt decrypt [OPTIONS] (-i <FILE>... | -p | --recovery-key | --recovery-key-file <FILE>) <INPUT>
  vcrypt inspect [--json] <INPUT>
  vcrypt export-age [OPTIONS] (-i <FILE>... | -p | --recovery-key | --recovery-key-file <FILE>) (-r <RECIPIENT>... | -g <LIST>... | --export-passphrase) <INPUT>
  vcrypt archive [--flat] [OPTIONS] (-r <RECIPIENT>... | -g <LIST>... | -p) -o <FILE> <PATH>...
  vcrypt extract [OPTIONS] (-i <FILE>... | -p | --recovery-key | --recovery-key-file <FILE>) -o <DIR> <INPUT>
  vcrypt zip create [OPTIONS] (-r <RECIPIENT>... | -g <LIST>... | --show-password) -o <DIR> <FILE>...
  vcrypt key <add|show|list|remove|rename|refresh|generate|public|self> ...
  vcrypt list <create|add|remove|delete|rename|show|list|resolve> ...
  vcrypt completion <bash|zsh|fish|powershell|nushell>
  vcrypt theme <show|set> ...";

const ROOT_EXAMPLES: &str = "\
Examples:
  vcrypt key generate age -o ~/.age/key.txt
  vcrypt encrypt --to alice report.pdf
  vcrypt encrypt --format age --to alice report.pdf
  vcrypt encrypt --list eng --passphrase -o release.vcrypt release.tar
  vcrypt decrypt -i ~/.age/key.txt report.pdf.vcrypt
  vcrypt inspect release.vcrypt

Run 'vcrypt <command> --help' for command-specific usage and examples.";

const ROOT_TEMPLATE: &str =
    "{about-with-newline}\n{usage-heading}\n  {usage}\n\n{all-args}\n{after-help}";
const SUB_TEMPLATE: &str =
    "{about-with-newline}\n{usage-heading} {usage}\n\n{all-args}\n{after-help}";

/// Root `vcrypt` CLI arguments.
#[derive(Debug, Parser)]
#[command(
    name = "vcrypt",
    version,
    about = "Vaelcrypt — local post-quantum .vcrypt & age encryption with pinned public keys.",
    override_usage = ROOT_USAGE,
    after_help = ROOT_EXAMPLES,
    help_template = ROOT_TEMPLATE,
    disable_help_subcommand = true
)]
pub(crate) struct Cli {
    /// Suppress advisory warnings and non-essential stderr status output.
    #[arg(short = 'q', long, global = true)]
    pub(crate) quiet: bool,

    /// Disable terminal progress bars and spinners.
    #[arg(long, global = true)]
    pub(crate) no_progress: bool,

    /// Use an explicit SQLite keybook file instead of the per-user keybook.
    #[arg(long, global = true, value_name = "FILE")]
    pub(crate) db: Option<PathBuf>,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub(crate) command: Commands,
}

/// Returns the `clap::Command` definition for help/completion inspection.
pub(crate) fn build_cli() -> Command {
    Cli::command()
}

/// Top-level `vcrypt` subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
    /// Encrypt a file or stdin into `.vcrypt` v1 (default) or `.age`.
    #[command(
        override_usage = "vcrypt encrypt [OPTIONS] (-r <RECIPIENT>... | -g <LIST>... | -p | --add-recovery-key | --recovery-key-file <FILE>) <INPUT>",
        after_help = "Examples:\n  vcrypt encrypt --to alice report.pdf\n  vcrypt encrypt --list eng --passphrase --add-recovery-key -o release.vcrypt release.tar\n  vcrypt encrypt --format age --armor --to alice secret.txt\n  vcrypt encrypt --to alice -o out.vcrypt -",
        help_template = SUB_TEMPLATE
    )]
    Encrypt(EncryptArgs),

    /// Decrypt a `.vcrypt` v1 or `.age` (binary/armored) file or stdin.
    #[command(
        override_usage = "vcrypt decrypt [OPTIONS] (-i <FILE>... | -p | --recovery-key | --recovery-key-file <FILE>) <INPUT>",
        after_help = "Examples:\n  vcrypt decrypt -i ~/.age/key.txt report.pdf.vcrypt\n  vcrypt decrypt --passphrase -o plain.txt secret.vcrypt\n  vcrypt decrypt --recovery-key -o plain.txt archive.vcrypt",
        help_template = SUB_TEMPLATE
    )]
    Decrypt(DecryptArgs),

    /// Inspect a `.vcrypt` v1 or `.age` header without decrypting its payload.
    #[command(
        override_usage = "vcrypt inspect [--json] <INPUT>",
        after_help = "Examples:\n  vcrypt inspect report.pdf.vcrypt\n  vcrypt inspect --json release.age",
        help_template = SUB_TEMPLATE
    )]
    Inspect(InspectArgs),

    /// Re-encrypt a `.vcrypt` v1 file directly into `.age` without disk plaintext staging.
    #[command(
        name = "export-age",
        override_usage = "vcrypt export-age [OPTIONS] (-i <FILE>... | -p | --recovery-key | --recovery-key-file <FILE>) (-r <RECIPIENT>... | -g <LIST>... | --export-passphrase) <INPUT>",
        after_help = "Examples:\n  vcrypt export-age -i ~/.age/key.txt --to bob -o bob.age doc.vcrypt\n  vcrypt export-age --passphrase --export-passphrase --armor -o out.age doc.vcrypt",
        help_template = SUB_TEMPLATE
    )]
    ExportAge(ExportAgeArgs),

    /// Pack files or directories into an encrypted TAR+Zstandard archive.
    #[command(
        override_usage = "vcrypt archive [--flat] [OPTIONS] (-r <RECIPIENT>... | -g <LIST>... | -p) -o <FILE> <PATH>...",
        after_help = "Examples:\n  vcrypt archive --to alice -o backup.tar.zst.vcrypt ./docs\n  vcrypt archive --flat --format age --to alice -o bundle.tar.zst.age a.txt b.txt",
        help_template = SUB_TEMPLATE
    )]
    Archive(ArchiveArgs),

    /// Authenticate and extract an encrypted `.tar.zst.vcrypt` or `.tar.zst.age` archive.
    #[command(
        override_usage = "vcrypt extract [OPTIONS] (-i <FILE>... | -p | --recovery-key | --recovery-key-file <FILE>) -o <DIR> <INPUT>",
        after_help = "Examples:\n  vcrypt extract -i ~/.age/key.txt -o ./restored backup.tar.zst.vcrypt\n  vcrypt extract --passphrase -o ./restored bundle.tar.zst.age",
        help_template = SUB_TEMPLATE
    )]
    Extract(ExtractArgs),

    /// Create an AES-256 AE-2 encrypted ZIP directory for interoperability.
    #[command(
        override_usage = "vcrypt zip create [OPTIONS] (-r <RECIPIENT>... | -g <LIST>... | --show-password) -o <DIR> <FILE>...",
        after_help = "Examples:\n  vcrypt zip create --to alice -o ./handoff report.pdf notes.txt\n  vcrypt zip create --show-password -o ./handoff report.pdf",
        help_template = SUB_TEMPLATE
    )]
    Zip(ZipArgs),

    /// Manage local keys, pinned contacts, forge imports, and self recipient settings.
    #[command(
        override_usage = "vcrypt key <add|show|list|remove|rename|refresh|generate|public|self> ...",
        after_help = "Examples:\n  vcrypt key generate age -o ~/.age/key.txt\n  vcrypt key add github:alice\n  vcrypt key add alice age1pq1...\n  vcrypt key list --search alice",
        help_template = SUB_TEMPLATE
    )]
    Key(KeyArgs),

    /// Manage named recipient lists (groups) and resolve deduplicated keys.
    #[command(
        visible_alias = "group",
        override_usage = "vcrypt list <create|add|remove|delete|rename|show|list|resolve> ...",
        after_help = "Examples:\n  vcrypt list create eng\n  vcrypt list add eng alice bob @ops\n  vcrypt list resolve eng\n  vcrypt list remove eng bob",
        help_template = SUB_TEMPLATE
    )]
    List(ListArgs),

    /// Generate shell tab-completion scripts.
    #[command(
        override_usage = "vcrypt completion <bash|zsh|fish|powershell|nushell>",
        after_help = "Examples:\n  vcrypt completion bash > ~/.local/share/bash-completion/completions/vcrypt\n  vcrypt completion fish > ~/.config/fish/completions/vcrypt.fish\n  vcrypt completion powershell > vcrypt.ps1",
        help_template = SUB_TEMPLATE
    )]
    Completion(CompletionArgs),

    /// Internal dynamic completion candidate query.
    #[command(name = "__complete", hide = true)]
    InternalComplete(InternalCompleteArgs),

    /// Inspect or configure terminal output theme preferences.
    #[command(
        override_usage = "vcrypt theme <show|set> ...",
        after_help = "Examples:\n  vcrypt theme show\n  vcrypt theme set dark\n  vcrypt theme set custom --text=#DCA0EE --background=#1B1221",
        help_template = SUB_TEMPLATE
    )]
    Theme(ThemeArgs),
}

/// Output container format selector.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum FormatArg {
    /// Native greenfield `.vcrypt` v1 chunked container.
    #[default]
    Vcrypt,
    /// Standard `c2sp.org/age` v1 format.
    Age,
}

/// AEAD cipher selector for `.vcrypt` v1.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum CipherArg {
    /// Select AES-256-GCM when hardware AES+CLMUL/PMULL is available, else ChaCha20-Poly1305.
    #[default]
    Auto,
    /// Force AES-256-GCM.
    #[value(name = "aes-256-gcm")]
    Aes256Gcm,
    /// Force ChaCha20-Poly1305.
    #[value(name = "chacha20-poly1305")]
    ChaCha20Poly1305,
}

/// Arguments for `vcrypt encrypt`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools, reason = "clap CLI flags")]
pub(crate) struct EncryptArgs {
    /// Output container format (default: vcrypt).
    #[arg(short = 'f', long, value_enum, default_value_t = FormatArg::Vcrypt)]
    pub(crate) format: FormatArg,

    /// AEAD cipher for `.vcrypt` v1 [default: auto].
    #[arg(long, value_enum, value_name = "CIPHER")]
    pub(crate) cipher: Option<CipherArg>,

    /// Plaintext chunk size in bytes for `.vcrypt` v1 (`65536..=4194304`, power of two).
    #[arg(long, value_name = "BYTES")]
    pub(crate) chunk_size: Option<u32>,

    /// Acknowledge storing unencrypted UTC timestamp and MIME metadata in `.vcrypt` v1.
    #[arg(long)]
    pub(crate) public_metadata: bool,

    /// Declared lowercase `type/subtype` MIME media type (requires `--public-metadata`).
    #[arg(long, value_name = "TYPE", requires = "public_metadata")]
    pub(crate) mime: Option<String>,

    /// Recipient public key or pinned contact name (repeatable).
    #[arg(short = 'r', long = "to", value_name = "RECIPIENT")]
    pub(crate) to: Vec<String>,

    /// Saved recipient list / group name (repeatable).
    #[arg(
        short = 'g',
        long = "list",
        visible_alias = "group",
        value_name = "NAME"
    )]
    pub(crate) list: Vec<String>,

    /// Prompt securely for a passphrase slot.
    #[arg(short = 'p', long)]
    pub(crate) passphrase: bool,

    /// Generate a fresh `VCR1` recovery key, add a recovery slot, and print it once.
    #[arg(long)]
    pub(crate) add_recovery_key: bool,

    /// Add a recovery slot using a `VCR1` recovery key read from `<FILE>`.
    #[arg(long, value_name = "FILE")]
    pub(crate) recovery_key_file: Option<PathBuf>,

    /// Emit ASCII-armored `.age` output (valid only with `--format age`).
    #[arg(short = 'a', long)]
    pub(crate) armor: bool,

    /// Do not auto-include the configured self public key.
    #[arg(long)]
    pub(crate) no_self: bool,

    /// Reject any non-post-quantum recipient.
    #[arg(long)]
    pub(crate) pqc_only: bool,

    /// Suppress post-quantum advisory warnings.
    #[arg(long)]
    pub(crate) no_pq_warn: bool,

    /// Output path (`-` for stdout; never overwrites existing files).
    #[arg(short = 'o', long, value_name = "FILE")]
    pub(crate) output: Option<PathBuf>,

    /// Input file path (or `-` for stdin).
    #[arg(value_name = "INPUT")]
    pub(crate) input: PathBuf,
}

/// Arguments for `vcrypt decrypt`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools, reason = "clap CLI flags")]
pub(crate) struct DecryptArgs {
    /// Identity file (`age` secret key or OpenSSH PEM; repeatable).
    #[arg(short = 'i', long = "identity", value_name = "FILE")]
    pub(crate) identity: Vec<PathBuf>,

    /// Prompt securely for a decryption passphrase.
    #[arg(short = 'p', long)]
    pub(crate) passphrase: bool,

    /// Read a `VCR1` recovery key from `<FILE>`.
    #[arg(long, value_name = "FILE")]
    pub(crate) recovery_key_file: Option<PathBuf>,

    /// Prompt securely on the foreground terminal for a `VCR1` recovery key.
    #[arg(long)]
    pub(crate) recovery_key: bool,

    /// Reject classical-only encrypted inputs.
    #[arg(long)]
    pub(crate) pqc_only: bool,

    /// Suppress post-quantum advisory notes.
    #[arg(long)]
    pub(crate) no_pq_warn: bool,

    /// Output path (`-` for stdout; existing files are never overwritten).
    #[arg(short = 'o', long, value_name = "FILE")]
    pub(crate) output: Option<PathBuf>,

    /// Encrypted input file path (or `-` for stdin).
    #[arg(value_name = "INPUT")]
    pub(crate) input: PathBuf,
}

/// Arguments for `vcrypt inspect`.
#[derive(Debug, Args)]
pub(crate) struct InspectArgs {
    /// Emit machine-readable JSON summary.
    #[arg(long)]
    pub(crate) json: bool,

    /// Encrypted file path (or `-` for stdin).
    #[arg(value_name = "INPUT")]
    pub(crate) input: PathBuf,
}

/// Arguments for `vcrypt export-age`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools, reason = "clap CLI flags")]
pub(crate) struct ExportAgeArgs {
    /// Source identity file to unlock `.vcrypt` v1 (repeatable).
    #[arg(short = 'i', long = "identity", value_name = "FILE")]
    pub(crate) identity: Vec<PathBuf>,

    /// Prompt securely for the source `.vcrypt` passphrase.
    #[arg(short = 'p', long)]
    pub(crate) passphrase: bool,

    /// Read a source `VCR1` recovery key from `<FILE>`.
    #[arg(long, value_name = "FILE")]
    pub(crate) recovery_key_file: Option<PathBuf>,

    /// Prompt securely for a source `VCR1` recovery key.
    #[arg(long)]
    pub(crate) recovery_key: bool,

    /// Export recipient public key or pinned contact name (repeatable).
    #[arg(short = 'r', long = "to", value_name = "RECIPIENT")]
    pub(crate) to: Vec<String>,

    /// Saved recipient list / group name for the exported `.age` (repeatable).
    #[arg(
        short = 'g',
        long = "list",
        visible_alias = "group",
        value_name = "NAME"
    )]
    pub(crate) list: Vec<String>,

    /// Prompt securely for a new passphrase on the exported `.age` output.
    #[arg(long)]
    pub(crate) export_passphrase: bool,

    /// Emit ASCII-armored `.age` output.
    #[arg(short = 'a', long)]
    pub(crate) armor: bool,

    /// Do not auto-include the configured self public key in export recipients.
    #[arg(long)]
    pub(crate) no_self: bool,

    /// Enforce post-quantum policy on source and exported targets.
    #[arg(long)]
    pub(crate) pqc_only: bool,

    /// Suppress post-quantum advisory warnings/notes.
    #[arg(long)]
    pub(crate) no_pq_warn: bool,

    /// Output `.age` path (`-` for stdout; never overwrites existing files).
    #[arg(short = 'o', long, value_name = "FILE")]
    pub(crate) output: Option<PathBuf>,

    /// Source `.vcrypt` v1 input file path (or `-` for stdin).
    #[arg(value_name = "INPUT")]
    pub(crate) input: PathBuf,
}

/// Arguments for `vcrypt archive`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools, reason = "clap CLI flags")]
pub(crate) struct ArchiveArgs {
    /// Pack explicit regular files by unique portable basename without directory recursion.
    #[arg(long)]
    pub(crate) flat: bool,

    /// Output container format (default: vcrypt).
    #[arg(short = 'f', long, value_enum, default_value_t = FormatArg::Vcrypt)]
    pub(crate) format: FormatArg,

    /// AEAD cipher for `.vcrypt` v1 [default: auto].
    #[arg(long, value_enum, value_name = "CIPHER")]
    pub(crate) cipher: Option<CipherArg>,

    /// Plaintext chunk size in bytes for `.vcrypt` v1 (`65536..=4194304`, power of two).
    #[arg(long, value_name = "BYTES")]
    pub(crate) chunk_size: Option<u32>,

    /// Recipient public key or pinned contact name (repeatable).
    #[arg(short = 'r', long = "to", value_name = "RECIPIENT")]
    pub(crate) to: Vec<String>,

    /// Saved recipient list / group name (repeatable).
    #[arg(
        short = 'g',
        long = "list",
        visible_alias = "group",
        value_name = "NAME"
    )]
    pub(crate) list: Vec<String>,

    /// Prompt securely for a passphrase.
    #[arg(short = 'p', long)]
    pub(crate) passphrase: bool,

    /// Emit ASCII-armored `.age` output (valid only with `--format age`).
    #[arg(short = 'a', long)]
    pub(crate) armor: bool,

    /// Do not auto-include the configured self public key.
    #[arg(long)]
    pub(crate) no_self: bool,

    /// Reject any non-post-quantum recipient.
    #[arg(long)]
    pub(crate) pqc_only: bool,

    /// Suppress post-quantum advisory warnings.
    #[arg(long)]
    pub(crate) no_pq_warn: bool,

    /// Output archive path (never overwrites existing files).
    #[arg(short = 'o', long, value_name = "FILE")]
    pub(crate) output: PathBuf,

    /// Input files or directories to pack.
    #[arg(value_name = "PATH", required = true)]
    pub(crate) paths: Vec<PathBuf>,
}

/// Arguments for `vcrypt extract`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools, reason = "clap CLI flags")]
pub(crate) struct ExtractArgs {
    /// Identity file (`age` secret key or OpenSSH PEM; repeatable).
    #[arg(short = 'i', long = "identity", value_name = "FILE")]
    pub(crate) identity: Vec<PathBuf>,

    /// Prompt securely for a decryption passphrase.
    #[arg(short = 'p', long)]
    pub(crate) passphrase: bool,

    /// Read a `VCR1` recovery key from `<FILE>`.
    #[arg(long, value_name = "FILE")]
    pub(crate) recovery_key_file: Option<PathBuf>,

    /// Prompt securely on the foreground terminal for a `VCR1` recovery key.
    #[arg(long)]
    pub(crate) recovery_key: bool,

    /// Reject classical-only encrypted archives.
    #[arg(long)]
    pub(crate) pqc_only: bool,

    /// Suppress post-quantum advisory notes.
    #[arg(long)]
    pub(crate) no_pq_warn: bool,

    /// New destination directory path (must not already exist).
    #[arg(short = 'o', long, value_name = "DIR")]
    pub(crate) output: PathBuf,

    /// Encrypted archive input file (or `-` for stdin).
    #[arg(value_name = "INPUT")]
    pub(crate) input: PathBuf,
}

/// Arguments for `vcrypt zip`.
#[derive(Debug, Args)]
pub(crate) struct ZipArgs {
    /// `zip` subcommand.
    #[command(subcommand)]
    pub(crate) command: ZipCommands,
}

/// Subcommands under `vcrypt zip`.
#[derive(Debug, Subcommand)]
pub(crate) enum ZipCommands {
    /// Create a new directory containing an AES-256 AE-2 `archive.zip` and `password.age`.
    #[command(
        override_usage = "vcrypt zip create [OPTIONS] (-r <RECIPIENT>... | -g <LIST>... | --show-password) -o <DIR> <FILE>...",
        after_help = "Examples:\n  vcrypt zip create --to alice -o ./handoff report.pdf\n  vcrypt zip create --show-password -o ./handoff report.pdf",
        help_template = SUB_TEMPLATE
    )]
    Create(ZipCreateArgs),
}

/// Arguments for `vcrypt zip create`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools, reason = "clap CLI flags")]
pub(crate) struct ZipCreateArgs {
    /// Recipient public key or pinned contact name (repeatable).
    #[arg(short = 'r', long = "to", value_name = "RECIPIENT")]
    pub(crate) to: Vec<String>,

    /// Saved recipient list / group name (repeatable).
    #[arg(
        short = 'g',
        long = "list",
        visible_alias = "group",
        value_name = "NAME"
    )]
    pub(crate) list: Vec<String>,

    /// Do not auto-include the configured self public key.
    #[arg(long)]
    pub(crate) no_self: bool,

    /// Display the generated ZIP password on the foreground controlling terminal instead of writing `password.age`.
    #[arg(long)]
    pub(crate) show_password: bool,

    /// Reject any non-post-quantum recipient.
    #[arg(long)]
    pub(crate) pqc_only: bool,

    /// Suppress post-quantum advisory warnings.
    #[arg(long)]
    pub(crate) no_pq_warn: bool,

    /// New destination directory path (must not already exist).
    #[arg(short = 'o', long, value_name = "DIR")]
    pub(crate) output: PathBuf,

    /// Regular files to include in `archive.zip`.
    #[arg(value_name = "FILE", required = true)]
    pub(crate) files: Vec<PathBuf>,
}

/// Arguments for `vcrypt key`.
#[derive(Debug, Args)]
pub(crate) struct KeyArgs {
    /// `key` subcommand.
    #[command(subcommand)]
    pub(crate) command: KeyCommands,
}

/// Subcommands under `vcrypt key`.
#[derive(Debug, Subcommand)]
pub(crate) enum KeyCommands {
    /// Pin a local contact key or import keys from a forge account (`github:user`, etc.).
    #[command(
        override_usage = "vcrypt key add [--name <NAME>] [--append] [--preview [--json]] <TARGET> [<PUBLIC_KEY>]",
        after_help = "Examples:\n  vcrypt key add github:alice\n  vcrypt key add --preview --json github:alice\n  vcrypt key add alice age1pq1...\n  vcrypt key add --name alice age1pq1...\n  vcrypt key add alice ssh-ed25519 AAAA... --append",
        help_template = SUB_TEMPLATE
    )]
    Add(KeyAddArgs),

    /// Show details and pinned keys for a contact or forge account.
    #[command(
        override_usage = "vcrypt key show [--json] <NAME_OR_ACCOUNT>",
        help_template = SUB_TEMPLATE
    )]
    Show(KeyShowArgs),

    /// List pinned contacts and keys.
    #[command(
        visible_alias = "ls",
        override_usage = "vcrypt key list [--search <TERM>] [--raw] [--json]",
        help_template = SUB_TEMPLATE
    )]
    List(KeyListArgs),

    /// Remove a contact (or one key fingerprint from a local contact).
    #[command(
        visible_alias = "rm",
        override_usage = "vcrypt key remove [--key <FINGERPRINT>] [--yes] <NAME_OR_ACCOUNT>",
        help_template = SUB_TEMPLATE
    )]
    Remove(KeyRemoveArgs),

    /// Rename a saved contact atomically across keybook and lists.
    #[command(
        override_usage = "vcrypt key rename <OLD> <NEW>",
        help_template = SUB_TEMPLATE
    )]
    Rename(KeyRenameArgs),

    /// Refresh pinned keys for a forge account with diff preview and confirmation.
    #[command(
        override_usage = "vcrypt key refresh [--preview [--json]] <ACCOUNT>",
        help_template = SUB_TEMPLATE
    )]
    Refresh(KeyRefreshArgs),

    /// Generate a new unencrypted identity file (defaults to post-quantum `age1pq1...`).
    #[command(
        override_usage = "vcrypt key generate [age|ssh-ed25519] [--classic] -o <FILE>",
        after_help = "Examples:\n  vcrypt key generate -o ~/.age/key.txt\n  vcrypt key generate age -o ~/.age/key.txt\n  vcrypt key generate age --classic -o ~/.age/classic.txt\n  vcrypt key generate ssh-ed25519 -o ~/.ssh/vcrypt_ed25519",
        help_template = SUB_TEMPLATE
    )]
    Generate(KeyGenerateArgs),

    /// Print the shareable public key(s) corresponding to an identity file.
    #[command(
        override_usage = "vcrypt key public <IDENTITY_FILE>",
        help_template = SUB_TEMPLATE
    )]
    Public(KeyPublicArgs),

    /// Configure the optional self-inclusion public recipient.
    #[command(
        name = "self",
        override_usage = "vcrypt key self <set <PUBLIC_KEY> | show | clear>",
        help_template = SUB_TEMPLATE
    )]
    SelfCmd(KeySelfArgs),
}

/// Arguments for `vcrypt key add`.
#[derive(Debug, Args)]
pub(crate) struct KeyAddArgs {
    /// Contact name when supplying `<PUBLIC_KEY>` as the sole positional argument.
    #[arg(long, value_name = "NAME")]
    pub(crate) name: Option<String>,

    /// Append an additional key to an existing local contact.
    #[arg(long)]
    pub(crate) append: bool,

    /// Preview a forge import pin diff without modifying the keybook.
    #[arg(long)]
    pub(crate) preview: bool,

    /// Emit machine-readable JSON pin diff (requires `--preview`).
    #[arg(long, requires = "preview")]
    pub(crate) json: bool,

    /// Forge account (`github:alice`), local contact name, or public key when `--name` is set.
    #[arg(value_name = "TARGET")]
    pub(crate) target: String,

    /// Public key string when adding `<NAME> <PUBLIC_KEY>` positionally.
    #[arg(value_name = "PUBLIC_KEY")]
    pub(crate) public_key: Option<String>,
}

/// Arguments for `vcrypt key show`.
#[derive(Debug, Args)]
pub(crate) struct KeyShowArgs {
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub(crate) json: bool,

    /// Contact name or canonical `provider:handle`.
    #[arg(value_name = "NAME_OR_ACCOUNT")]
    pub(crate) target: String,
}

/// Arguments for `vcrypt key list`.
#[derive(Debug, Args)]
pub(crate) struct KeyListArgs {
    /// Filter contacts by name, fingerprint, or key kind substring.
    #[arg(long, value_name = "TERM")]
    pub(crate) search: Option<String>,

    /// Include full canonical public key strings.
    #[arg(long)]
    pub(crate) raw: bool,

    /// Emit machine-readable JSON array.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Arguments for `vcrypt key remove`.
#[derive(Debug, Args)]
pub(crate) struct KeyRemoveArgs {
    /// Remove only the key matching this `SHA256:...` fingerprint from a local contact.
    #[arg(long, value_name = "FINGERPRINT")]
    pub(crate) key: Option<String>,

    /// Skip interactive confirmation prompt.
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,

    /// Contact name or canonical `provider:handle`.
    #[arg(value_name = "NAME_OR_ACCOUNT")]
    pub(crate) target: String,
}

/// Arguments for `vcrypt key rename`.
#[derive(Debug, Args)]
pub(crate) struct KeyRenameArgs {
    /// Existing contact name or canonical `provider:handle`.
    #[arg(value_name = "OLD")]
    pub(crate) old: String,

    /// New local contact name.
    #[arg(value_name = "NEW")]
    pub(crate) new: String,
}

/// Arguments for `vcrypt key refresh`.
#[derive(Debug, Args)]
pub(crate) struct KeyRefreshArgs {
    /// Preview a forge pin refresh diff without modifying the keybook.
    #[arg(long)]
    pub(crate) preview: bool,

    /// Emit machine-readable JSON pin diff (requires `--preview`).
    #[arg(long, requires = "preview")]
    pub(crate) json: bool,

    /// Pinned forge account (`github:alice`, `gitlab:alice`, `codeberg:alice`, `srht:alice`).
    #[arg(value_name = "ACCOUNT")]
    pub(crate) account: String,
}

/// Key generation algorithm kind.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum KeyKindArg {
    /// Native age key (ML-KEM-768+X25519 post-quantum by default, or X25519 with `--classic`).
    #[default]
    Age,
    /// Unencrypted OpenSSH Ed25519 key (classical).
    #[value(name = "ssh-ed25519")]
    SshEd25519,
}

/// Arguments for `vcrypt key generate`.
#[derive(Debug, Args)]
pub(crate) struct KeyGenerateArgs {
    /// Key algorithm (`age` default, or `ssh-ed25519`).
    #[arg(value_enum, value_name = "KIND")]
    pub(crate) kind: Option<KeyKindArg>,

    /// Generate a classical X25519 `age1...` key instead of post-quantum `age1pq1...`.
    #[arg(long)]
    pub(crate) classic: bool,

    /// Reject generating classical keys.
    #[arg(long)]
    pub(crate) pqc_only: bool,

    /// Suppress post-quantum advisory warnings.
    #[arg(long)]
    pub(crate) no_pq_warn: bool,

    /// Output path for the new private key file (never overwrites existing files).
    #[arg(short = 'o', long, value_name = "FILE")]
    pub(crate) output: PathBuf,
}

/// Arguments for `vcrypt key public`.
#[derive(Debug, Args)]
pub(crate) struct KeyPublicArgs {
    /// Identity file (`age` secret key or OpenSSH PEM).
    #[arg(value_name = "IDENTITY_FILE")]
    pub(crate) identity_file: PathBuf,
}

/// Arguments for `vcrypt key self`.
#[derive(Debug, Args)]
pub(crate) struct KeySelfArgs {
    /// `key self` subcommand.
    #[command(subcommand)]
    pub(crate) command: KeySelfCommands,
}

/// Subcommands under `vcrypt key self`.
#[derive(Debug, Subcommand)]
pub(crate) enum KeySelfCommands {
    /// Configure your public recipient for automatic inclusion during encryption.
    Set {
        /// Public recipient (`age1pq1...`, `age1...`, `ssh-*`, etc.).
        #[arg(value_name = "PUBLIC_KEY")]
        public_key: String,
        /// Reject configuring a classical self recipient.
        #[arg(long)]
        pqc_only: bool,
        /// Suppress post-quantum advisory warnings.
        #[arg(long)]
        no_pq_warn: bool,
    },
    /// Show the configured self public recipient.
    Show,
    /// Clear the configured self public recipient.
    Clear,
}

/// Arguments for `vcrypt list` (alias `group`).
#[derive(Debug, Args)]
pub(crate) struct ListArgs {
    /// `list` subcommand.
    #[command(subcommand)]
    pub(crate) command: ListCommands,
}

/// Subcommands under `vcrypt list`.
#[derive(Debug, Subcommand)]
pub(crate) enum ListCommands {
    /// Create a new empty recipient list.
    Create {
        /// Recipient list name.
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Add one or more contacts, public keys, or nested `@list` members.
    Add {
        /// Target list name.
        #[arg(value_name = "NAME")]
        name: String,
        /// Members to add (`<contact>`, `<public-key>`, or `@<list>`).
        #[arg(value_name = "MEMBER", required = true)]
        members: Vec<String>,
    },
    /// Remove one or more direct members from a recipient list.
    #[command(visible_alias = "rm")]
    Remove {
        /// Target list name.
        #[arg(value_name = "NAME")]
        name: String,
        /// Direct members to remove (`<contact>`, `<public-key>`, or `@<list>`).
        #[arg(value_name = "MEMBER", required = true)]
        members: Vec<String>,
    },
    /// Delete a recipient list and inbound `@list` references without deleting contacts.
    Delete {
        /// Target list name.
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Rename a recipient list atomically.
    Rename {
        /// Existing list name.
        #[arg(value_name = "OLD")]
        old: String,
        /// New list name.
        #[arg(value_name = "NEW")]
        new: String,
    },
    /// Inspect direct members and parent lists of a recipient list.
    Show {
        /// Print raw public key strings instead of fingerprints for inline key members.
        #[arg(long)]
        raw_members: bool,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// Target list name.
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// List all recipient list names.
    #[command(visible_alias = "ls")]
    List {
        /// Emit machine-readable JSON array.
        #[arg(long)]
        json: bool,
    },
    /// Dry-run resolution showing deduplicated keys, fingerprints, PQC status, and attribution chains.
    Resolve {
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// One or more list names to resolve.
        #[arg(value_name = "NAME", required = true)]
        names: Vec<String>,
    },
}

/// Supported completion shells.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub(crate) enum ShellArg {
    /// GNU Bash completion script.
    Bash,
    /// Zsh completion function (`#compdef vcrypt`).
    Zsh,
    /// Fish shell completions.
    Fish,
    /// PowerShell native `Register-ArgumentCompleter` script.
    #[value(name = "powershell")]
    PowerShell,
    /// Nushell custom completion script.
    Nushell,
}

/// Arguments for `vcrypt completion`.
#[derive(Debug, Args)]
pub(crate) struct CompletionArgs {
    /// Target shell.
    #[arg(value_enum, value_name = "SHELL")]
    pub(crate) shell: ShellArg,
}

/// Hidden dynamic completion query targets.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub(crate) enum CompleteTargetArg {
    /// Saved contacts (local and forge accounts).
    Contacts,
    /// Pinned forge accounts (`provider:handle`).
    #[value(name = "forge-accounts")]
    ForgeAccounts,
    /// Saved recipient lists.
    Lists,
    /// Direct members of `--list <NAME>`.
    #[value(name = "list-members")]
    ListMembers,
    /// Supported `key generate` kinds.
    #[value(name = "key-kinds")]
    KeyKinds,
    /// Supported `completion` shells.
    Shells,
}

/// Arguments for hidden `vcrypt __complete`.
#[derive(Debug, Args)]
pub(crate) struct InternalCompleteArgs {
    /// Candidate category to query.
    #[arg(value_enum, value_name = "TARGET")]
    pub(crate) target: CompleteTargetArg,

    /// Recipient list name (required for `list-members`).
    #[arg(long, value_name = "NAME")]
    pub(crate) list: Option<String>,

    /// Optional candidate prefix after `--`.
    #[arg(last = true, value_name = "PREFIX")]
    pub(crate) prefix: Vec<String>,
}

/// Arguments for `vcrypt theme`.
#[derive(Debug, Args)]
pub(crate) struct ThemeArgs {
    /// `theme` subcommand.
    #[command(subcommand)]
    pub(crate) command: ThemeCommands,
}

/// Subcommands under `vcrypt theme`.
#[derive(Debug, Subcommand)]
pub(crate) enum ThemeCommands {
    /// Show the configured terminal theme.
    Show {
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Set the terminal theme preference.
    Set {
        /// Theme preset or `custom`.
        #[command(subcommand)]
        mode: ThemeSetCommands,
    },
}

/// Modes under `vcrypt theme set`.
#[derive(Debug, Subcommand)]
pub(crate) enum ThemeSetCommands {
    /// Uncolored plain output (default).
    Plain,
    /// Zero-cyan light terminal theme (`vellum-plum`).
    Light,
    /// Zero-cyan dark terminal theme (`obsidian-plum`).
    Dark,
    /// Custom zero-cyan `#RRGGBB` theme with `>= 4.5:1` WCAG contrast.
    Custom {
        /// Foreground text color in `#RRGGBB` format.
        #[arg(long, value_name = "RGB")]
        text: String,
        /// Optional background color in `#RRGGBB` format.
        #[arg(long, value_name = "RGB")]
        background: Option<String>,
    },
}
