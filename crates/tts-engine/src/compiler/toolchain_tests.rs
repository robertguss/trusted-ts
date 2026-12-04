use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::resolve_tsc;

struct Tree(PathBuf);

impl Tree {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "tts-parse-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp tree");
        Self(path)
    }

    fn file(&self, rel: &str) -> PathBuf {
        let path = self.0.join(rel);
        fs::create_dir_all(path.parent().expect("file parent")).expect("create parent");
        fs::write(&path, "#!/bin/sh\nexit 0\n").expect("write executable stub");
        path
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn resolve(
    explicit: Option<&OsStr>,
    starts: &[PathBuf],
    exe_dir: Option<&Path>,
    toolchain: Option<&OsStr>,
    home: Option<&Path>,
    path: &[PathBuf],
) -> PathBuf {
    resolve_tsc(explicit, starts, exe_dir, toolchain, home, path)
}

#[test]
fn explicit_tts_tsc_wins_without_existence_check() {
    let explicit = OsStr::new("/definitely/missing/tsgo");
    assert_eq!(
        resolve(Some(explicit), &[], None, None, None, &[]),
        PathBuf::from(explicit)
    );
}

#[test]
fn nearest_node_modules_prefers_tsgo_then_tsc() {
    let tree = Tree::new();
    let tsgo = tree.file("repo/node_modules/.bin/tsgo");
    let start = tree.0.join("repo/src/deep");
    fs::create_dir_all(&start).expect("create nested source");
    assert_eq!(
        resolve(None, std::slice::from_ref(&start), None, None, None, &[]),
        tsgo
    );
    fs::remove_file(&tsgo).expect("remove tsgo");
    let tsc = tree.file("repo/node_modules/.bin/tsc");
    assert_eq!(resolve(None, &[start], None, None, None, &[]), tsc);
}

#[test]
fn bundled_toolchain_order_is_exe_then_env_then_home_then_path() {
    let tree = Tree::new();
    let exe = tree.file("exe/toolchain/bin/tsgo");
    let env_ts = tree.file("envtool/bin/tsgo");
    let home_ts = tree.file("home/.local/share/trusted-ts/toolchain/bin/tsgo");
    let path_ts = tree.file("path/tsgo");
    let exe_dir = tree.0.join("exe");
    let envtool = tree.0.join("envtool");
    let env_dir = envtool.as_os_str();
    let home = tree.0.join("home");
    let path_dirs = [tree.0.join("path")];
    assert_eq!(
        resolve(
            None,
            &[],
            Some(&exe_dir),
            Some(env_dir),
            Some(&home),
            &path_dirs
        ),
        exe
    );
    fs::remove_file(&exe).expect("remove exe tsgo");
    assert_eq!(
        resolve(
            None,
            &[],
            Some(&exe_dir),
            Some(env_dir),
            Some(&home),
            &path_dirs
        ),
        env_ts
    );
    fs::remove_file(&env_ts).expect("remove env tsgo");
    assert_eq!(
        resolve(
            None,
            &[],
            Some(&exe_dir),
            Some(env_dir),
            Some(&home),
            &path_dirs
        ),
        home_ts
    );
    fs::remove_file(&home_ts).expect("remove home tsgo");
    assert_eq!(
        resolve(
            None,
            &[],
            Some(&exe_dir),
            Some(env_dir),
            Some(&home),
            &path_dirs
        ),
        path_ts
    );
}

#[test]
fn toolchain_dir_accepts_direct_binary_and_path_prefers_tsgo() {
    let tree = Tree::new();
    let direct = tree.file("toolchain/tsgo");
    let toolchain_dir = tree.0.join("toolchain");
    let toolchain = toolchain_dir.as_os_str();
    assert_eq!(resolve(None, &[], None, Some(toolchain), None, &[]), direct);
    fs::remove_file(&direct).expect("remove direct tsgo");
    let tsc = tree.file("path/tsc");
    tree.file("path/tsgo");
    assert_eq!(
        resolve(None, &[], None, None, None, &[tree.0.join("path")]),
        tree.0.join("path/tsgo")
    );
    fs::remove_file(tree.0.join("path/tsgo")).expect("remove path tsgo");
    assert_eq!(
        resolve(None, &[], None, None, None, &[tree.0.join("path")]),
        tsc
    );
}

#[test]
fn empty_overrides_are_ignored_and_missing_everything_falls_back_to_tsc() {
    assert_eq!(
        resolve(
            Some(OsStr::new("")),
            &[],
            None,
            Some(OsStr::new("")),
            None,
            &[]
        ),
        PathBuf::from("tsc")
    );
}
