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
