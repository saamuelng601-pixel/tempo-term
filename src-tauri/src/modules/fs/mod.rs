//! File system module: directory listing, file reads and search for the
//! explorer and editor.

mod dir;
mod guard;
mod ops;
mod search;

pub use dir::DirEntry;
pub use search::GrepMatch;

use guard::{guard_path, Access};

#[tauri::command]
pub fn fs_home_dir() -> String {
    dir::home_dir()
}

#[tauri::command]
pub fn fs_read_dir(path: String) -> Result<Vec<DirEntry>, String> {
    dir::read_dir(&path)
}

#[tauri::command]
pub fn fs_read_file(path: String) -> Result<String, String> {
    guard_path(&path, Access::Read)?;
    std::fs::read_to_string(&path).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn fs_write_file(path: String, contents: String) -> Result<(), String> {
    guard_path(&path, Access::Write)?;
    std::fs::write(&path, contents).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn fs_list_files(root: String, limit: Option<usize>) -> Vec<String> {
    search::list_files(&root, limit.unwrap_or(20000))
}

#[tauri::command]
pub fn fs_grep(
    root: String,
    query: String,
    limit: Option<usize>,
) -> Result<Vec<GrepMatch>, String> {
    let matches = search::grep(&root, &query, limit.unwrap_or(500))?;
    // Never surface lines from a crown-jewel secret: grep reads file contents,
    // so an unfiltered match on `~/.ssh/id_rsa` would be a read-anything channel.
    Ok(matches
        .into_iter()
        .filter(|m| guard::is_readable(&m.path))
        .collect())
}

#[tauri::command]
pub fn fs_create_file(path: String) -> Result<(), String> {
    guard_path(&path, Access::Write)?;
    ops::create_file(&path)
}

#[tauri::command]
pub fn fs_create_dir(path: String) -> Result<(), String> {
    guard_path(&path, Access::Write)?;
    ops::create_dir(&path)
}

#[tauri::command]
pub fn fs_delete(path: String) -> Result<(), String> {
    guard_path(&path, Access::Write)?;
    ops::delete(&path)
}

#[tauri::command]
pub fn fs_rename(from: String, to: String) -> Result<(), String> {
    guard_path(&from, Access::Write)?;
    guard_path(&to, Access::Write)?;
    ops::rename(&from, &to)
}

#[tauri::command]
pub fn fs_reveal(path: String) -> Result<(), String> {
    guard_path(&path, Access::Read)?;
    ops::reveal(&path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn scratch(tag: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!("tempoterm-fs-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(path: &Path, contents: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    #[test]
    fn read_and_grep_do_not_surface_non_allowlisted_ssh_content() {
        let root = scratch("ssh-read-grep");
        let private_key = root.join(".ssh").join("github");
        let public_key = root.join(".ssh").join("id_ed25519.pub");
        let config = root.join(".ssh").join("config");
        write(&private_key, "needle private key");
        write(&public_key, "needle public key");
        write(&config, "needle safe config");

        assert!(fs_read_file(private_key.to_string_lossy().into_owned()).is_err());
        assert!(fs_read_file(public_key.to_string_lossy().into_owned()).is_err());
        assert_eq!(
            fs_read_file(config.to_string_lossy().into_owned()).unwrap(),
            "needle safe config"
        );

        let matches = fs_grep(root.to_string_lossy().into_owned(), "needle".to_string(), None)
            .unwrap();
        assert!(matches.iter().all(|m| m.path != private_key.to_string_lossy()));
        assert!(matches.iter().all(|m| m.path != public_key.to_string_lossy()));
        assert!(matches.iter().any(|m| m.path == config.to_string_lossy()));

        let _ = fs::remove_dir_all(root);
    }
}
