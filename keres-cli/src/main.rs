use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use keres::padding::Padding;
use keres::prelude::*;
use keres::Vault;

fn vault_root() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("KERES_HOME") {
        if dir.is_empty() {
            return Err(Error::Operation("KERES_HOME is set but empty".into()));
        }
        return Ok(PathBuf::from(dir).join("vaults"));
    }
    match std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        Some(home) if !home.is_empty() => Ok(PathBuf::from(home).join(".keres").join("vaults")),
        Some(_) => Err(Error::Operation(
            "HOME is set but empty; unset it or set KERES_HOME".into(),
        )),
        None => Err(Error::Operation(
            "cannot determine home directory; set HOME or KERES_HOME".into(),
        )),
    }
}

fn vault_path(name: &str) -> Result<PathBuf> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') {
        return Err(Error::Operation(format!(
            "invalid vault name {name:?}: use a plain name, not a path"
        )));
    }
    let path = vault_root()?.join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(Error::Operation(format!(
                "refusing to use vault {}: it is a symlink",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Error::Operation(format!(
                "cannot access vault {}: {e}",
                path.display()
            )));
        }
    }
    Ok(path)
}

fn new_vault_path(name: &str) -> Result<PathBuf> {
    let path = vault_path(name)?;
    if path.exists() {
        return Err(Error::Operation(format!(
            "vault {name:?} already exists at {}",
            path.display()
        )));
    }
    Ok(path)
}

fn existing_vault_path(name: &str) -> Result<PathBuf> {
    let path = vault_path(name)?;
    if !path.is_dir() {
        return Err(Error::Operation(format!(
            "no vault named {name:?} at {} (create it with `keres init {name}`)",
            path.display()
        )));
    }
    Ok(path)
}

#[derive(Parser)]
#[command(name = "keres")]
#[command(version = keres::VERSION)]
#[command(about = "Encrypt your personal files or secrets", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Read the password from the first line of this file.
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        conflicts_with = "password_stdin"
    )]
    password_file: Option<PathBuf>,

    /// Read the password from the first line of standard input.
    #[arg(long, global = true, conflicts_with = "password_file")]
    password_stdin: bool,

    /// Unlock with an X25519 recipient private key instead of a password.
    ///
    /// Applies to data commands such as add, list, extract, and verify.
    /// Commands that change credentials still require a password.
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        conflicts_with_all = ["password_file", "password_stdin"]
    )]
    recipient_key: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new vault.
    Init {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Size-padding policy (none, adaptive, or a fixed bucket like 65536).
        #[arg(long, default_value = "none")]
        padding: String,
    },
    /// Add a file or folder to the vault.
    Add {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Path to the file or folder to add.
        path: PathBuf,
        /// Custom name in vault.
        #[arg(short, long)]
        name: Option<String>,
    },
    /// Replace an existing file entry with a new file.
    Replace {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Path to the new file contents.
        path: PathBuf,
        /// Name of the existing file entry in the vault.
        name: String,
    },
    /// Rename a top-level file or directory in the vault.
    Rename {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Current name in the vault.
        from: String,
        /// New name in the vault.
        to: String,
    },
    /// Remove a file or folder from the vault.
    Remove {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Name of the file/folder in vault.
        name: String,
        /// Remove without an interactive confirmation.
        #[arg(short, long)]
        force: bool,
    },
    /// List vault contents.
    List {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Include files inside directories.
        #[arg(short, long)]
        recursive: bool,
    },
    /// Extract/decrypt a file from the vault.
    Extract {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Name of the file in vault.
        name: String,
        /// Destination path.
        dest: PathBuf,
        /// Overwrite the destination if it already exists.
        #[arg(short, long)]
        force: bool,
    },
    /// Change the vault password.
    ChangePassword {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
    },
    /// Re-encrypt every entry under a fresh master key (deep rotation).
    ///
    /// Unlike change-password, this changes the data key itself. All other
    /// keyslots and any recovery kit are invalidated, and the vault ends up
    /// locked under the new password.
    Rotate {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Rotate without an interactive confirmation.
        #[arg(short, long)]
        force: bool,
    },
    /// Verify the integrity of all vault entries (full authentication).
    Verify {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// After a successful check, delete blobs that no entry references.
        #[arg(long)]
        prune: bool,
    },
    /// Show or change the vault's size-padding policy.
    Padding {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Set the policy (none, adaptive, or a fixed bucket like 65536).
        #[arg(long)]
        set: Option<String>,
    },
    /// Remove an entry and rotate the master key (forward key invalidation).
    Erase {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Name of the file/folder to erase.
        name: String,
        /// Erase without an interactive confirmation.
        #[arg(short, long)]
        force: bool,
    },
    /// Upgrade a vault written by an older release (0.5.x) to the current format.
    Migrate {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Migrate without an interactive confirmation.
        #[arg(short, long)]
        force: bool,
    },
    /// Create or use a printable recovery kit.
    Recovery {
        #[command(subcommand)]
        action: RecoveryCommands,
    },
    /// Manage vault passphrases (keyslots).
    Keyslot {
        #[command(subcommand)]
        action: KeyslotCommands,
    },
    /// Manage X25519 recipients (public-key access).
    Recipient {
        #[command(subcommand)]
        action: RecipientCommands,
    },
    /// Encrypt a single file.
    Encrypt {
        /// Path to the file to encrypt.
        input: PathBuf,
        /// Output encrypted file (default: random hashed name).
        output: Option<PathBuf>,
        /// Overwrite the output if it already exists.
        #[arg(short, long)]
        force: bool,
        /// Size-padding policy (none, adaptive, or a fixed bucket like 65536).
        #[arg(long, default_value = "none")]
        padding: String,
    },
    /// Decrypt a single file.
    Decrypt {
        /// Path to the encrypted file (.krs).
        input: PathBuf,
        /// Output decrypted file.
        output: PathBuf,
        /// Overwrite the output if it already exists.
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum RecoveryCommands {
    /// Create or replace the vault's printable recovery kit.
    Create {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Replace an existing kit (its old code stops working).
        #[arg(short, long)]
        force: bool,
    },
    /// Reset the vault password with a recovery code, consuming the kit.
    Use {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
    },
}

#[derive(Subcommand)]
enum KeyslotCommands {
    /// List keyslot ids (stored in plaintext in vault.config).
    List {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
    },
    /// Add an additional passphrase that unlocks the same vault.
    Add {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
    },
    /// Revoke a keyslot, authorized by a passphrase that will remain.
    Remove {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Keyslot id from `keres keyslot list`.
        slot: String,
    },
}

#[derive(Subcommand)]
enum RecipientCommands {
    /// Generate an X25519 recipient key pair.
    Generate {
        /// Write the private key to this file (owner-only on Unix).
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Overwrite the output file if it already exists.
        #[arg(short, long)]
        force: bool,
    },
    /// Grant a recipient access by wrapping the vault master key.
    Add {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Recipient public key, as printed by `keres recipient generate`.
        #[arg(long, value_name = "KEY")]
        public_key: String,
        /// Optional plaintext label (never put secrets in it).
        #[arg(long)]
        label: Option<String>,
    },
    /// List recipients (public metadata; no password needed).
    List {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
    },
    /// Revoke a recipient by id.
    Remove {
        /// Vault name (stored in `~/.keres/vaults/<name>`).
        vault: String,
        /// Recipient id from `keres recipient list`.
        id: String,
    },
}

/// Largest password or recipient-key file read by the CLI.
const MAX_CREDENTIAL_FILE_LEN: u64 = 64 * 1024;

/// Where the password for this invocation comes from.
///
/// Explicit flags win over `KERES_PASSWORD`, which wins over an interactive
/// prompt. `KERES_PASSWORD` is copied into a [`Zeroizing`] buffer and removed
/// from the process environment at startup, so it is not inherited by child
/// processes or read back later. Every password value is scrubbed when it is
/// dropped.
struct PasswordSource {
    file: Option<PathBuf>,
    stdin: bool,
    env_password: Option<Zeroizing<String>>,
}

impl PasswordSource {
    fn from_cli(file: Option<PathBuf>, stdin: bool) -> Self {
        let use_env = file.is_none() && !stdin;
        let env_password = if use_env {
            std::env::var("KERES_PASSWORD").ok().map(Zeroizing::new)
        } else {
            None
        };
        std::env::remove_var("KERES_PASSWORD");
        Self {
            file,
            stdin,
            env_password,
        }
    }

    fn read(&self, prompt: &str) -> Result<Zeroizing<String>> {
        let password = self.read_inner(prompt)?;
        if password.is_empty() {
            return Err(Error::Operation("password must not be empty".into()));
        }
        Ok(password)
    }

    fn read_inner(&self, prompt: &str) -> Result<Zeroizing<String>> {
        if let Some(path) = &self.file {
            let raw = read_secret_file(path, "password file")?;
            return Ok(Zeroizing::new(first_line(&raw).to_string()));
        }
        if self.stdin {
            return read_stdin_line();
        }
        if let Some(password) = &self.env_password {
            return Ok(password.clone());
        }
        prompt_interactive(prompt)
    }
}

/// Reads a UTF-8 credential file up to [`MAX_CREDENTIAL_FILE_LEN`] bytes.
fn read_secret_file(path: &Path, what: &str) -> Result<Zeroizing<String>> {
    let mut file = std::fs::File::open(path)
        .map_err(|e| Error::Operation(format!("cannot read {what} {}: {e}", path.display())))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_CREDENTIAL_FILE_LEN as usize + 1));
    (&mut file)
        .take(MAX_CREDENTIAL_FILE_LEN + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::Operation(format!("cannot read {what} {}: {e}", path.display())))?;
    if bytes.len() as u64 > MAX_CREDENTIAL_FILE_LEN {
        return Err(Error::Operation(format!(
            "{what} {} exceeds the {} byte limit",
            path.display(),
            MAX_CREDENTIAL_FILE_LEN
        )));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Error::Operation(format!("{what} {} is not valid UTF-8", path.display())))?;
    Ok(Zeroizing::new(text.to_owned()))
}

fn first_line(text: &str) -> &str {
    text.split(['\n', '\r']).next().unwrap_or("")
}

/// Reads a recipient private key from a file.
fn read_recipient_key(path: &Path) -> Result<RecipientKey> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(path).map_err(|e| {
            Error::Operation(format!("cannot read recipient key {}: {e}", path.display()))
        })?;
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(Error::Operation(format!(
                "recipient key {} is readable by other users (mode {:o}); run `chmod 600 {}`",
                path.display(),
                mode & 0o777,
                path.display()
            )));
        }
    }
    let raw = read_secret_file(path, "recipient key")?;
    RecipientKey::parse(first_line(&raw))
}

/// Opens and unlocks a vault with either a password or a recipient key.
fn unlock_vault(
    path: PathBuf,
    passwords: &PasswordSource,
    recipient_key: Option<&Path>,
) -> Result<Vault> {
    let mut vault = Vault::new(path);
    if let Some(file) = recipient_key {
        let key = read_recipient_key(file)?;
        vault.unlock_recipient(&key)?;
    } else {
        let password = passwords.read("Enter vault password")?;
        vault.unlock(password.as_str())?;
    }
    Ok(vault)
}

/// Rejects `--recipient-key` for commands that need a password credential.
fn reject_recipient_key(recipient_key: Option<&Path>, why: &str) -> Result<()> {
    if recipient_key.is_some() {
        return Err(Error::Operation(format!(
            "--recipient-key cannot be used here: {why}"
        )));
    }
    Ok(())
}

/// Writes a private key file that only the owner can read, even briefly.
fn write_private_key(path: &Path, bytes: &[u8], force: bool) -> Result<()> {
    if path.exists() {
        if !force {
            return Err(Error::Operation(format!(
                "{} already exists; pass --force to overwrite",
                path.display()
            )));
        }
        std::fs::remove_file(path).map_err(|e| {
            Error::Operation(format!(
                "cannot replace recipient key {}: {e}",
                path.display()
            ))
        })?;
    }

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| {
        Error::Operation(format!(
            "cannot create recipient key {}: {e}",
            path.display()
        ))
    })?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn read_stdin_line() -> Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    io::stdin()
        .read_line(&mut line)
        .map_err(|_| Error::Operation("failed to read password from stdin".into()))?;
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

fn prompt_interactive(prompt: &str) -> Result<Zeroizing<String>> {
    print!("{prompt}: ");
    io::stdout().flush().ok();
    if io::stdin().is_terminal() {
        let password = rpassword::read_password()
            .map_err(|_| Error::Operation("failed to read password".into()))?;
        Ok(Zeroizing::new(password))
    } else {
        // No TTY (piped input): read a plain line so scripts and CI can drive us.
        read_stdin_line()
    }
}

/// Reads a recovery code directly; password sources do not apply.
fn read_recovery_code() -> Result<Zeroizing<String>> {
    let code = prompt_interactive("Recovery code")?;
    if code.trim().is_empty() {
        return Err(Error::Operation("recovery code must not be empty".into()));
    }
    Ok(code)
}

/// Reads a new secret twice and checks the entries match.
///
/// The first password source may be a file or `KERES_PASSWORD`, so the new
/// secret is always prompted (or read from the next stdin lines when input is
/// piped) rather than reusing that source.
fn read_new_password(prompt: &str) -> Result<Zeroizing<String>> {
    let first = prompt_interactive(prompt)?;
    let second = prompt_interactive("Confirm new password")?;
    if first.as_str() != second.as_str() {
        return Err(Error::Operation("new passwords don't match".into()));
    }
    if first.is_empty() {
        return Err(Error::Operation("password must not be empty".into()));
    }
    Ok(first)
}

/// Asks for a yes/no answer. Returns an error when there is no terminal to
/// ask on, so a destructive operation in a script must opt in with `--force`.
fn confirm(prompt: &str) -> Result<bool> {
    if !io::stdin().is_terminal() {
        return Err(Error::Operation(
            "confirmation requires a terminal; pass --force to proceed".into(),
        ));
    }
    print!("{prompt} [y/N] ");
    io::stdout().flush().ok();
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .map_err(|_| Error::Operation("failed to read confirmation".into()))?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn refuse_overwrite(path: &Path, force: bool) -> Result<()> {
    if !force && path.exists() {
        return Err(Error::Operation(format!(
            "{} already exists; pass --force to overwrite",
            path.display()
        )));
    }
    Ok(())
}

fn format_size(size: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    match size {
        s if s >= GB => format!("{:.2} GB", s as f64 / GB as f64),
        s if s >= MB => format!("{:.2} MB", s as f64 / MB as f64),
        s if s >= KB => format!("{:.2} KB", s as f64 / KB as f64),
        s => format!("{s} B"),
    }
}

fn print_report(report: &IntegrityReport) {
    println!("Vault integrity check:");
    println!("  Entries total:   {}", report.total_entries);
    println!("  Entries verified: {}", report.verified);
    if report.missing.is_empty() && report.corrupted.is_empty() {
        println!("  Status: OK — all files present and authenticated");
        return;
    }
    println!("  Status: ISSUES FOUND");
    if !report.missing.is_empty() {
        println!("  Missing ({}):", report.missing.len());
        for name in &report.missing {
            println!("    - {name}");
        }
    }
    if !report.corrupted.is_empty() {
        println!("  Corrupted ({}):", report.corrupted.len());
        for name in &report.corrupted {
            println!("    - {name}");
        }
    }
}

fn parse_padding(value: &str) -> Result<Padding> {
    let value = value.trim();
    match value.to_ascii_lowercase().as_str() {
        "none" => Ok(Padding::None),
        "adaptive" => Ok(Padding::Adaptive),
        other => {
            let size: u64 = other
                .parse()
                .map_err(|_| Error::Operation(format!("unknown padding policy: {value}")))?;
            Padding::fixed(size)
        }
    }
}
fn main() {
    let cli = Cli::parse();
    let passwords = PasswordSource::from_cli(cli.password_file, cli.password_stdin);
    if let Err(e) = run(cli.command, &passwords, cli.recipient_key.as_deref()) {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

fn run(command: Commands, passwords: &PasswordSource, recipient_key: Option<&Path>) -> Result<()> {
    match command {
        Commands::Init { vault, padding } => {
            reject_recipient_key(recipient_key, "creating a vault sets its initial password")?;
            let path = new_vault_path(&vault)?;
            let password = passwords.read("Enter vault password")?;
            let confirm = passwords.read("Confirm password")?;
            if password.as_str() != confirm.as_str() {
                return Err(Error::Operation("passwords don't match".into()));
            }
            let padding = parse_padding(&padding)?;
            Vault::new(path.clone()).init_with_padding(password.as_str(), padding)?;
            println!("Vault '{}' created at {}", vault, path.display());
        }
        Commands::Add { vault, path, name } => {
            let dir = existing_vault_path(&vault)?;
            let mut v = unlock_vault(dir, passwords, recipient_key)?;
            v.add(&path, name.as_deref())?;
            println!("Added successfully!");
        }
        Commands::Replace { vault, path, name } => {
            let dir = existing_vault_path(&vault)?;
            let mut v = unlock_vault(dir, passwords, recipient_key)?;
            v.replace(&path, &name)?;
            println!("Replaced successfully!");
        }
        Commands::Rename { vault, from, to } => {
            let dir = existing_vault_path(&vault)?;
            let mut v = unlock_vault(dir, passwords, recipient_key)?;
            v.rename(&from, &to)?;
            println!("Renamed '{from}' to '{to}'");
        }
        Commands::Remove { vault, name, force } => {
            let dir = existing_vault_path(&vault)?;
            if !force
                && !confirm(&format!(
                    "Remove '{name}' from vault '{vault}'? This cannot be undone."
                ))?
            {
                println!("Aborted.");
                return Ok(());
            }
            let mut v = unlock_vault(dir, passwords, recipient_key)?;
            v.remove(&name)?;
            println!("Removed successfully!");
        }
        Commands::List { vault, recursive } => {
            let dir = existing_vault_path(&vault)?;
            let v = unlock_vault(dir, passwords, recipient_key)?;
            let files = if recursive {
                v.list_recursive()?
            } else {
                v.list()?
            };
            if files.is_empty() {
                println!("Vault is empty");
                return Ok(());
            }
            println!("{:<40} {:>12} TYPE", "NAME", "SIZE");
            println!("{}", "-".repeat(60));
            for e in files {
                let size_str = if e.is_directory {
                    "-".to_string()
                } else {
                    format_size(e.size)
                };
                let type_str = if e.is_directory { "dir" } else { "file" };
                println!("{:<40} {:>12} {}", e.name, size_str, type_str);
            }
        }
        Commands::Extract {
            vault,
            name,
            dest,
            force,
        } => {
            let dir = existing_vault_path(&vault)?;
            refuse_overwrite(&dest, force)?;
            let v = unlock_vault(dir, passwords, recipient_key)?;
            let out = v.extract(&name, &dest)?;
            println!("Extracted to: {}", out.display());
        }
        Commands::ChangePassword { vault } => {
            reject_recipient_key(
                recipient_key,
                "changing a password needs the current password",
            )?;
            let dir = existing_vault_path(&vault)?;
            let old = passwords.read("Current password")?;
            let new = read_new_password("New password")?;
            if new.as_str() == old.as_str() {
                return Err(Error::Operation(
                    "new password must differ from the current password".into(),
                ));
            }
            Vault::new(dir).change_password(old.as_str(), new.as_str())?;
            println!("Password changed successfully!");
        }
        Commands::Rotate { vault, force } => {
            reject_recipient_key(
                recipient_key,
                "rotation replaces the master key and needs the current password",
            )?;
            let dir = existing_vault_path(&vault)?;
            let v = Vault::new(dir.clone());
            let slots = v.keyslots()?.len();
            let recipients = v.recipients()?.len();
            let has_kit = v.has_recovery_kit();
            let extra: Vec<String> = [
                (slots.saturating_sub(1) > 0).then(|| {
                    format!(
                        "{} other keyslot{} will be revoked",
                        slots - 1,
                        if slots == 2 { "" } else { "s" }
                    )
                }),
                (recipients > 0).then(|| {
                    format!(
                        "{recipients} recipient{} will be revoked",
                        if recipients == 1 { "" } else { "s" }
                    )
                }),
                has_kit.then(|| "the recovery kit will be deleted".to_string()),
            ]
            .into_iter()
            .flatten()
            .collect();
            let consequences = if extra.is_empty() {
                String::new()
            } else {
                format!(" {};", extra.join(" and "))
            };
            if !force
                && !confirm(&format!(
                    "Rotate vault '{vault}'? Every entry is re-encrypted under a fresh master key;{} the vault is left locked under the new password.",
                    consequences
                ))?
            {
                println!("Aborted.");
                return Ok(());
            }
            let old = passwords.read("Current password")?;
            let new = read_new_password("New password")?;
            if new.as_str() == old.as_str() {
                return Err(Error::Operation(
                    "new password must differ from the current password".into(),
                ));
            }
            let report = Vault::new(dir).rotate(old.as_str(), new.as_str())?;
            println!(
                "Rotated: re-encrypted {} {} ({}).",
                report.entries,
                if report.entries == 1 {
                    "entry"
                } else {
                    "entries"
                },
                format_size(report.bytes)
            );
            if report.discarded_keyslots > 0 {
                println!(
                    "Revoked {} other keyslot{}.",
                    report.discarded_keyslots,
                    if report.discarded_keyslots == 1 {
                        ""
                    } else {
                        "s"
                    }
                );
            }
            if report.discarded_recipients > 0 {
                println!(
                    "Revoked {} recipient{}; re-add them with `keres recipient add`.",
                    report.discarded_recipients,
                    if report.discarded_recipients == 1 {
                        ""
                    } else {
                        "s"
                    }
                );
            }
            if report.recovery_kit_removed {
                println!(
                    "Removed the old recovery kit; create a new one with `keres recovery create`."
                );
            }
            println!("The vault is locked; unlock it with the new password.");
        }
        Commands::Keyslot { action } => {
            reject_recipient_key(recipient_key, "keyslot management needs a password")?;
            match action {
                KeyslotCommands::List { vault } => {
                    let dir = existing_vault_path(&vault)?;
                    let slots = Vault::new(dir).keyslots()?;
                    println!("{:<20} NOTE", "SLOT");
                    println!("{}", "-".repeat(60));
                    for slot in slots {
                        let note = if slot.id == "legacy" {
                            "legacy config; converted on the next key change"
                        } else {
                            ""
                        };
                        println!("{:<20} {}", slot.id, note);
                    }
                }
                KeyslotCommands::Add { vault } => {
                    let dir = existing_vault_path(&vault)?;
                    let current = passwords.read("Current vault password")?;
                    let new = read_new_password("New passphrase")?;
                    if new.as_str() == current.as_str() {
                        return Err(Error::Operation(
                            "new passphrase must differ from the current passphrase".into(),
                        ));
                    }
                    let slot = Vault::new(dir).add_keyslot(current.as_str(), new.as_str())?;
                    println!("Added keyslot {}.", slot.id);
                    println!(
                        "Store the new passphrase separately; any keyslot unlocks the same vault."
                    );
                }
                KeyslotCommands::Remove { vault, slot } => {
                    let dir = existing_vault_path(&vault)?;
                    let password = passwords.read("Password for a keyslot that will remain")?;
                    Vault::new(dir).remove_keyslot(&slot, password.as_str())?;
                    println!("Removed keyslot {slot}.");
                }
            }
        }
        Commands::Recipient { action } => match action {
            RecipientCommands::Generate { out, force } => {
                let key = RecipientKey::generate();
                let public = key.public_key();
                match out {
                    Some(path) => {
                        let mut contents = Zeroizing::new(key.export().as_bytes().to_vec());
                        contents.push(b'\n');
                        write_private_key(&path, &contents, force)?;
                        println!(
                            "Private key written to {} (keep it secret; it is not stored in the vault).",
                            path.display()
                        );
                        println!("Recipient public key:");
                        println!("  {public}");
                    }
                    None => {
                        println!(
                            "Recipient private key (store it securely; it will not be shown again):"
                        );
                        println!("  {}", key.export().as_str());
                        println!("Recipient public key:");
                        println!("  {public}");
                    }
                }
            }
            RecipientCommands::Add {
                vault,
                public_key,
                label,
            } => {
                reject_recipient_key(
                    recipient_key,
                    "adding a recipient needs the authorizing password",
                )?;
                let dir = existing_vault_path(&vault)?;
                let public = RecipientPublicKey::parse(&public_key)?;
                let password = passwords.read("Authorizing vault password")?;
                let info =
                    Vault::new(dir).add_recipient(password.as_str(), &public, label.as_deref())?;
                println!("Added recipient {}.", info.id);
                println!("Recipient public key: {}", info.public_key);
                println!(
                    "The recipient can unlock with their private key; at least one password keyslot remains."
                );
            }
            RecipientCommands::List { vault } => {
                let dir = existing_vault_path(&vault)?;
                let recipients = Vault::new(dir).recipients()?;
                if recipients.is_empty() {
                    println!("No recipients configured.");
                    return Ok(());
                }
                println!("{:<20} {:<24} PUBLIC KEY", "ID", "LABEL");
                println!("{}", "-".repeat(110));
                for recipient in recipients {
                    println!(
                        "{:<20} {:<24} {}",
                        recipient.id,
                        recipient.label.as_deref().unwrap_or("-"),
                        recipient.public_key
                    );
                }
            }
            RecipientCommands::Remove { vault, id } => {
                reject_recipient_key(
                    recipient_key,
                    "removing a recipient needs the authorizing password",
                )?;
                let dir = existing_vault_path(&vault)?;
                let password = passwords.read("Authorizing vault password")?;
                Vault::new(dir).remove_recipient(&id, password.as_str())?;
                println!("Removed recipient {id}.");
                println!(
                    "Removal is forward-looking; run `keres rotate` to invalidate copied configs."
                );
            }
        },
        Commands::Verify { vault, prune } => {
            let dir = existing_vault_path(&vault)?;
            let mut v = Vault::new(dir);
            let report = if recipient_key.is_some() {
                let unlocked = unlock_vault(v.path().to_path_buf(), passwords, recipient_key)?;
                v = unlocked;
                v.verify_unlocked()?
            } else {
                let password = passwords.read("Enter vault password")?;
                v.verify(password.as_str())?
            };
            let ok = report.missing.is_empty() && report.corrupted.is_empty();
            print_report(&report);
            if !ok {
                std::process::exit(1);
            }
            if prune {
                if !v.is_unlocked() {
                    let password = passwords.read("Enter vault password")?;
                    v.unlock(password.as_str())?;
                }
                let removed = v.prune_orphans()?;
                println!("Pruned {removed} orphaned file(s)");
            }
        }
        Commands::Padding { vault, set } => {
            let dir = existing_vault_path(&vault)?;
            let mut v = unlock_vault(dir, passwords, recipient_key)?;
            if let Some(value) = set {
                let padding = parse_padding(&value)?;
                v.set_padding(padding)?;
                println!("Padding policy set to {}", padding);
            } else {
                let padding = v.padding()?;
                println!("Padding policy: {}", padding);
            }
        }
        Commands::Erase { vault, name, force } => {
            reject_recipient_key(
                recipient_key,
                "erase rotates the master key and needs the current password",
            )?;
            let dir = existing_vault_path(&vault)?;
            if !force
                && !confirm(&format!(
                    "Erase '{name}' from vault '{vault}'? This re-encrypts every other entry under a fresh master key."
                ))?
            {
                println!("Aborted.");
                return Ok(());
            }
            let password = passwords.read("Enter vault password")?;
            let new_password = read_new_password("New password after erase")?;
            if new_password.as_str() == password.as_str() {
                return Err(Error::Operation(
                    "new password must differ from the current password".into(),
                ));
            }
            let mut v = Vault::new(dir);
            v.unlock(password.as_str())?;
            let report = v.erase(&name, new_password.as_str())?;
            println!(
                "Erased '{}': re-encrypted {} {} ({}).",
                name,
                report.entries,
                if report.entries == 1 {
                    "entry"
                } else {
                    "entries"
                },
                format_size(report.bytes)
            );
        }
        Commands::Migrate { vault, force } => {
            reject_recipient_key(recipient_key, "migration needs the current password")?;
            let dir = existing_vault_path(&vault)?;
            if !force
                && !confirm(&format!(
                    "Migrate vault '{vault}' to the current format? Every entry is re-encrypted in place."
                ))?
            {
                println!("Aborted.");
                return Ok(());
            }
            let password = passwords.read("Enter vault password")?;
            let report = Vault::new(dir).migrate(password.as_str())?;
            println!(
                "Migrated {} {} ({} re-encrypted).",
                report.entries,
                if report.entries == 1 {
                    "entry"
                } else {
                    "entries"
                },
                format_size(report.bytes)
            );
        }
        Commands::Recovery { action } => {
            reject_recipient_key(recipient_key, "recovery management needs a password")?;
            match action {
                RecoveryCommands::Create { vault, force } => {
                    let dir = existing_vault_path(&vault)?;
                    let mut v = Vault::new(dir.clone());
                    if v.has_recovery_kit() && !force {
                        return Err(Error::Operation(format!(
                        "vault {vault:?} already has a recovery kit; pass --force to replace it (the old code will stop working)"
                    )));
                    }
                    let password = passwords.read("Enter vault password")?;
                    let code = v.create_recovery_kit(password.as_str())?;
                    println!("Recovery code (store it offline; it will not be shown again):");
                    println!("  {}", code.expose());
                    println!(
                        "A wrapped copy of the master key was written to {}.",
                        dir.join("vault.recovery").display()
                    );
                    println!("Keep the code separate from the vault: either alone is not enough.");
                }
                RecoveryCommands::Use { vault } => {
                    let dir = existing_vault_path(&vault)?;
                    let code = read_recovery_code()?;
                    let new = read_new_password("New password")?;
                    Vault::new(dir).recover(code.as_str(), new.as_str())?;
                    println!(
                    "Vault recovered. The recovery kit was consumed; create a new one if needed."
                );
                }
            }
        }
        Commands::Encrypt {
            input,
            output,
            force,
            padding,
        } => {
            reject_recipient_key(recipient_key, "single-file encryption uses a password")?;
            if let Some(out) = &output {
                refuse_overwrite(out, force)?;
            }
            let password = passwords.read("Enter encryption password")?;
            let padding = parse_padding(&padding)?;
            let out_path = if padding.is_none() {
                keres::encrypt_file(password.as_str(), &input, output.as_deref())?
            } else {
                keres::encrypt_file_with_padding(
                    password.as_str(),
                    &input,
                    output.as_deref(),
                    padding,
                )?
            };
            println!("Encrypted to: {}", out_path.display());
        }
        Commands::Decrypt {
            input,
            output,
            force,
        } => {
            reject_recipient_key(recipient_key, "single-file decryption uses a password")?;
            refuse_overwrite(&output, force)?;
            let password = passwords.read("Enter decryption password")?;
            let original_name = keres::decrypt_file(password.as_str(), &input, &output)?;
            println!("Decrypted '{original_name}' to: {}", output.display());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    #[test]
    fn recipient_key_conflicts_with_password_sources() {
        for args in [
            vec![
                "keres",
                "--recipient-key",
                "k",
                "--password-file",
                "p",
                "list",
                "v",
            ],
            vec![
                "keres",
                "--recipient-key",
                "k",
                "--password-stdin",
                "list",
                "v",
            ],
        ] {
            let error = Cli::try_parse_from(args).err().unwrap();
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn global_recipient_key_can_follow_the_subcommand() {
        let cli =
            Cli::try_parse_from(["keres", "list", "personal", "--recipient-key", "alice.key"])
                .unwrap();
        assert_eq!(cli.recipient_key.as_deref(), Some(Path::new("alice.key")));
        assert!(matches!(
            cli.command,
            Commands::List {
                ref vault,
                recursive: false
            } if vault == "personal"
        ));
    }

    #[test]
    fn recipient_commands_parse() {
        let cli = Cli::try_parse_from([
            "keres",
            "recipient",
            "add",
            "personal",
            "--public-key",
            "keres1abc",
            "--label",
            "laptop",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Recipient {
                action: RecipientCommands::Add {
                    ref vault,
                    ref public_key,
                    ref label,
                }
            } if vault == "personal" && public_key == "keres1abc" && label.as_deref() == Some("laptop")
        ));

        let cli = Cli::try_parse_from(["keres", "recipient", "list", "personal"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Recipient {
                action: RecipientCommands::List { ref vault }
            } if vault == "personal"
        ));

        let cli = Cli::try_parse_from([
            "keres",
            "recipient",
            "remove",
            "personal",
            "0123456789abcdef",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Recipient {
                action: RecipientCommands::Remove { ref vault, ref id }
            } if vault == "personal" && id == "0123456789abcdef"
        ));
    }

    #[test]
    fn recipient_generate_defaults_to_stdout_and_honors_force() {
        let cli = Cli::try_parse_from(["keres", "recipient", "generate"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Recipient {
                action: RecipientCommands::Generate {
                    out: None,
                    force: false
                }
            }
        ));

        let cli = Cli::try_parse_from([
            "keres",
            "recipient",
            "generate",
            "--out",
            "alice.key",
            "--force",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Recipient {
                action: RecipientCommands::Generate { ref out, force: true }
            } if out.as_deref() == Some(Path::new("alice.key"))
        ));
    }

    #[test]
    fn recipient_key_is_rejected_by_password_only_helpers() {
        assert!(reject_recipient_key(None, "why").is_ok());
        assert!(reject_recipient_key(Some(Path::new("key")), "why").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn recipient_key_files_must_not_be_group_or_world_readable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("alice.key");
        let key = RecipientKey::generate();
        std::fs::write(&path, key.export().as_str()).unwrap();

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let error = read_recipient_key(&path).err().unwrap();
        assert!(error.to_string().contains("readable by other users"));

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let parsed = read_recipient_key(&path).unwrap();
        assert_eq!(parsed.public_key(), key.public_key());
    }

    #[cfg(unix)]
    #[test]
    fn generated_key_files_are_owner_only_and_never_clobbered() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("alice.key");
        write_private_key(&path, b"first\n", false).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"first\n");

        assert!(write_private_key(&path, b"second\n", false).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"first\n");

        write_private_key(&path, b"second\n", true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second\n");
    }

    #[test]
    fn list_accepts_recursive_and_recipient_key_together() {
        let cli = Cli::try_parse_from([
            "keres",
            "--recipient-key",
            "alice.key",
            "list",
            "personal",
            "--recursive",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::List {
                ref vault,
                recursive: true
            } if vault == "personal"
        ));
        assert_eq!(cli.recipient_key.as_deref(), Some(Path::new("alice.key")));
    }

    #[test]
    fn password_files_are_bounded_and_use_only_the_first_line() {
        let dir = tempfile::tempdir().unwrap();
        let line_path = dir.path().join("password.txt");
        std::fs::write(&line_path, b"secret\nignored\n").unwrap();
        let source = PasswordSource {
            file: Some(line_path),
            stdin: false,
            env_password: None,
        };
        assert_eq!(source.read("pw").unwrap().as_str(), "secret");

        let big_path = dir.path().join("big-password.txt");
        std::fs::write(&big_path, vec![b'a'; MAX_CREDENTIAL_FILE_LEN as usize + 1]).unwrap();
        let source = PasswordSource {
            file: Some(big_path),
            stdin: false,
            env_password: None,
        };
        let error = source.read("pw").unwrap_err().to_string();
        assert!(error.contains("exceeds the 65536 byte limit"), "{error}");
    }

    #[test]
    fn recipient_key_files_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.key");
        std::fs::write(&path, vec![b'a'; MAX_CREDENTIAL_FILE_LEN as usize + 1]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let error = read_recipient_key(&path).unwrap_err().to_string();
        assert!(error.contains("exceeds the 65536 byte limit"), "{error}");
    }

    #[test]
    fn cli_captures_and_removes_keres_password_from_the_environment() {
        std::env::set_var("KERES_PASSWORD", "from-environment");
        let source = PasswordSource::from_cli(None, false);
        assert!(std::env::var_os("KERES_PASSWORD").is_none());
        assert_eq!(
            source.read("password").unwrap().as_str(),
            "from-environment"
        );
        assert_eq!(
            source.read("confirmation").unwrap().as_str(),
            "from-environment"
        );
    }
}
