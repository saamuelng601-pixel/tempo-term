//! Path guard for the unrestricted `fs_*` commands (defense-in-depth).
//!
//! These commands take absolute paths straight from the webview, so a
//! compromised or prompt-injected frontend could ask the backend to read or
//! destroy credentials. This guard refuses the highest-value secret files and
//! blocks writes into the `.ssh` directory.
//!
//! Scope & non-goals (be honest about the boundary this can and cannot draw):
//! - This is a *denylist*, deliberately narrow so it never blocks ordinary
//!   editing — a project's `.env`, `*.pem`, `.npmrc`, or the ssh `config` /
//!   `known_hosts` stay openable/readable.
//! - It is NOT a workspace sandbox. The app's terminals run a real shell with
//!   full filesystem access, so this cannot (and does not try to) confine what
//!   the user — or a CLI agent the user launched — can reach. `cat ~/.ssh/id_rsa`
//!   in a pane needs no `fs_*` invoke at all.
//! - Its job is to complement the strict CSP: even if a stray `fs_*` invoke
//!   slips through, it must not be able to hand a private key to the webview or
//!   overwrite `~/.ssh/authorized_keys`.
//!
//! Paths are canonicalized before matching so a rule keyed on a directory name
//! (`.ssh`, `.gnupg`, `.aws`) can't be dodged by a symlink that hides the name.

use std::path::{Component, Path, PathBuf};

/// What the caller is about to do with the path. Reads block crown-jewel secrets
/// and private SSH material; writes are additionally blocked inside `.ssh`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Access {
    /// Reading a file's contents (fs_read_file, surfaced fs_grep matches,
    /// fs_reveal).
    Read,
    /// Creating, modifying, moving or deleting (fs_write_file, fs_create_file,
    /// fs_create_dir, fs_delete, fs_rename).
    Write,
}

/// Resolve `..` / symlinks where possible so directory-name rules see the real
/// ancestry. Falls back to a lexical cleanup when the path (or its parent, for
/// a not-yet-existing write target) can't be canonicalized — never fails open.
fn resolve(path: &str) -> PathBuf {
    let p = Path::new(path);
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    // Write targets often don't exist yet: canonicalize the parent and re-attach
    // the final component so the ancestry is still real symlink-resolved names.
    if let (Some(parent), Some(name)) = (p.parent(), p.file_name()) {
        if !parent.as_os_str().is_empty() {
            if let Ok(cparent) = std::fs::canonicalize(parent) {
                return cparent.join(name);
            }
        }
    }
    lexical_clean(p)
}

/// Minimal lexical normalisation (drop `.`, pop on `..`) for paths we couldn't
/// canonicalize. Not a security boundary on its own — just best effort so the
/// name-based rules still fire when the filesystem can't resolve the path.
fn lexical_clean(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn lc_name(p: &Path) -> String {
    p.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// True if any path component equals `dir` (case-insensitive).
fn has_dir(p: &Path, dir: &str) -> bool {
    p.components()
        .any(|c| c.as_os_str().to_string_lossy().eq_ignore_ascii_case(dir))
}

/// Crown-jewel secrets: blocked for BOTH read and write. Leaking or losing any
/// of these is high-impact, and none is something you'd normally open as text
/// in this editor.
fn is_crown_jewel(resolved: &Path, name: &str) -> bool {
    has_dir(resolved, ".gnupg")                        // GPG private keyring
        || (has_dir(resolved, ".aws") && name == "credentials")
        || name == ".git-credentials"                          // plaintext git creds
        || name == ".netrc"
        || name == "_netrc"                                    // plaintext creds
        || name == ".pgpass"                                   // postgres password file
        || name == "secrets.enc"                               // this app's own key store
        || (has_dir(resolved, "keychains") && has_dir(resolved, "library")) // macOS keychain db
}

/// A `.ssh` read is safe only for these direct children. Private keys commonly
/// have arbitrary names, so filename-pattern matching is not a safe denylist.
fn is_allowed_ssh_read(resolved: &Path, name: &str) -> bool {
    resolved
        .parent()
        .is_some_and(|parent| lc_name(parent) == ".ssh")
        && (name == "config" || name == "known_hosts")
}

/// All writes inside `.ssh` are refused. Reads are refused too, except for the
/// explicit non-secret allowlist above.
fn is_write_protected(resolved: &Path) -> bool {
    has_dir(resolved, ".ssh")
}

fn is_read_protected(resolved: &Path, name: &str) -> bool {
    has_dir(resolved, ".ssh") && !is_allowed_ssh_read(resolved, name)
}

/// Refuse `access` to `path` if it names a protected secret. Ok(()) means the
/// operation may proceed.
pub fn guard_path(path: &str, access: Access) -> Result<(), String> {
    let resolved = resolve(path);
    let name = lc_name(&resolved);
    let blocked = is_crown_jewel(&resolved, &name)
        || (access == Access::Write && is_write_protected(&resolved))
        || (access == Access::Read && is_read_protected(&resolved, &name));
    if blocked {
        Err("access to this path is blocked for security".to_string())
    } else {
        Ok(())
    }
}

/// Whether a file's *contents* may be surfaced to the frontend. Used to drop
/// crown-jewel files from `fs_grep` results so grep can't become a
/// read-anything exfiltration channel.
pub fn is_readable(path: &str) -> bool {
    guard_path(path, Access::Read).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    /// A unique temp dir for one test, created fresh.
    fn scratch(tag: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!("tempoterm-guard-{}-{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn touch(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, "x").unwrap();
    }

    fn s(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn ssh_reads_allow_only_config_and_known_hosts() {
        let d = scratch("ssh");
        let key = d.join(".ssh").join("github");
        let config = d.join(".ssh").join("config");
        let known_hosts = d.join(".ssh").join("known_hosts");
        let pubkey = d.join(".ssh").join("id_ed25519.pub");
        touch(&key);
        touch(&config);
        touch(&known_hosts);
        touch(&pubkey);
        // Arbitrary key names and public-key files under .ssh are not readable.
        assert!(guard_path(&s(&key), Access::Read).is_err());
        assert!(guard_path(&s(&key), Access::Write).is_err());
        assert!(guard_path(&s(&config), Access::Read).is_ok());
        assert!(guard_path(&s(&known_hosts), Access::Read).is_ok());
        assert!(guard_path(&s(&pubkey), Access::Read).is_err());
        // Writes remain blocked even for the readable entries.
        assert!(guard_path(&s(&config), Access::Write).is_err());
        assert!(guard_path(&s(&known_hosts), Access::Write).is_err());
        assert!(guard_path(&s(&pubkey), Access::Write).is_err());
    }

    #[test]
    fn ssh_config_is_readable_but_write_protected() {
        let d = scratch("ssh-config");
        let cfg = d.join(".ssh").join("config");
        let authk = d.join(".ssh").join("authorized_keys");
        touch(&cfg);
        touch(&authk);
        // Only config is readable; authorized_keys is not in the allowlist.
        assert!(guard_path(&s(&cfg), Access::Read).is_ok());
        assert!(guard_path(&s(&authk), Access::Read).is_err());
        // but a stray invoke must not overwrite or delete them
        assert!(guard_path(&s(&cfg), Access::Write).is_err());
        assert!(guard_path(&s(&authk), Access::Write).is_err());
    }

    #[test]
    fn blocks_high_value_credential_files() {
        let d = scratch("creds");
        for rel in [
            ".aws/credentials",
            ".gnupg/private-keys-v1.d/key",
            ".git-credentials",
            ".netrc",
            ".pgpass",
            "secrets.enc",
        ] {
            let p = d.join(rel);
            touch(&p);
            assert!(
                guard_path(&s(&p), Access::Read).is_err(),
                "expected read blocked: {rel}"
            );
            assert!(
                guard_path(&s(&p), Access::Write).is_err(),
                "expected write blocked: {rel}"
            );
        }
    }

    #[test]
    fn allows_ordinary_editable_files() {
        // The guard must not get in the way of normal editing.
        let d = scratch("ordinary");
        for rel in [".env", ".env.local", "cert.pem", "server.key", ".npmrc", ".aws/config", "README.md"] {
            let p = d.join(rel);
            touch(&p);
            assert!(
                guard_path(&s(&p), Access::Read).is_ok(),
                "expected read allowed: {rel}"
            );
            assert!(
                guard_path(&s(&p), Access::Write).is_ok(),
                "expected write allowed: {rel}"
            );
        }
    }

    #[test]
    fn write_target_that_does_not_exist_yet_is_still_guarded() {
        // .aws exists, but `credentials` inside it does not — the parent must
        // still be canonicalized so the rule fires on a create/write.
        let d = scratch("nonexistent");
        fs::create_dir_all(d.join(".aws")).unwrap();
        let target = d.join(".aws").join("credentials");
        assert!(!target.exists());
        assert!(guard_path(&s(&target), Access::Write).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn canonicalization_defeats_a_symlinked_directory_bypass() {
        use std::os::unix::fs::symlink;
        // Real secret dir named `.gnupg`; a symlink `innocent` points at it.
        // The lexical path `innocent/key` hides the `.gnupg` component, so only
        // canonicalization catches it.
        let d = scratch("symlink");
        let real = d.join(".gnupg");
        touch(&real.join("key"));
        let link = d.join("innocent");
        symlink(&real, &link).unwrap();
        let sneaky = link.join("key");
        // sanity: the lexical path really does not contain ".gnupg"
        assert!(!s(&sneaky).contains(".gnupg"));
        assert!(guard_path(&s(&sneaky), Access::Read).is_err());
    }

    #[test]
    fn is_readable_matches_read_guard() {
        let d = scratch("readable");
        let secret = d.join(".ssh").join("github");
        let plain = d.join("notes.txt");
        touch(&secret);
        touch(&plain);
        assert!(!is_readable(&s(&secret)));
        assert!(is_readable(&s(&plain)));
    }
}
