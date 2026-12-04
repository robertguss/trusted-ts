use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;
use std::{fs, io};

fn tree_paths(trees: &BTreeSet<PathBuf>) -> Vec<(PathBuf, bool)> {
    let mut todo: Vec<_> = trees.iter().cloned().map(|path| (path, 0)).collect();
    let mut paths = Vec::new();
    while let Some((path, depth)) = todo.pop() {
        let dir = fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir());
        if dir
            && depth < 16
            && let Ok(entries) = fs::read_dir(&path)
        {
            todo.extend(entries.flatten().map(|entry| (entry.path(), depth + 1)));
        }
        paths.push((path, dir));
    }
    paths
}

#[cfg(target_os = "linux")]
use std::{
    collections::HashMap,
    ffi::{CString, OsStr},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    time::Instant,
};

#[cfg(target_os = "linux")]
pub(super) struct WatchSet {
    fd: OwnedFd,
    paths: BTreeSet<PathBuf>,
    trees: BTreeSet<PathBuf>,
    dirs: HashMap<i32, Vec<PathBuf>>,
}

#[cfg(target_os = "linux")]
impl WatchSet {
    pub(super) fn new(paths: BTreeSet<PathBuf>, trees: BTreeSet<PathBuf>) -> io::Result<Self> {
        const EVENTS: u32 = libc::IN_MOVED_TO
            | libc::IN_CLOSE_WRITE
            | libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_MOVED_FROM
            | libc::IN_ATTRIB
            | libc::IN_DELETE_SELF
            | libc::IN_MOVE_SELF;
        // SAFETY: inotify_init1 takes only flags.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the descriptor was newly opened and is owned by this WatchSet.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut dirs: HashMap<i32, Vec<PathBuf>> = HashMap::new();
        let parents = paths
            .iter()
            .chain(&trees)
            .filter_map(|path| path.parent().map(std::path::Path::to_path_buf));
        let nested = tree_paths(&trees)
            .into_iter()
            .filter_map(|(path, dir)| dir.then_some(path));
        let directories = parents.chain(nested).collect::<BTreeSet<_>>();
        for directory in &directories {
            let parent = directory.as_path();
            let parent = parent
                .ancestors()
                .find(|path| path.is_dir())
                .unwrap_or(parent);
            let name = CString::new(parent.as_os_str().as_bytes())?;
            // SAFETY: name is NUL terminated and the descriptor remains open.
            let key = unsafe { libc::inotify_add_watch(fd.as_raw_fd(), name.as_ptr(), EVENTS) };
            if key < 0 {
                return Err(io::Error::last_os_error());
            }
            let aliases = dirs.entry(key).or_default();
            if !aliases.iter().any(|path| path == parent) {
                aliases.push(parent.to_path_buf());
            }
        }
        Ok(Self {
            fd,
            paths,
            trees,
            dirs,
        })
    }

    fn ready(&self, timeout: Duration) -> io::Result<bool> {
        let mut fd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: fd points to one initialized pollfd for the duration of the call.
        let ready = unsafe { libc::poll(&mut fd, 1, timeout.as_millis() as i32) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(error)
            };
        }
        Ok(ready > 0)
    }

    fn collect(&self, changed: &mut BTreeSet<PathBuf>) -> io::Result<bool> {
        let mut bytes = [0_u8; 8192];
        // SAFETY: bytes is writable for its whole length and fd is owned by self.
        let n = unsafe { libc::read(self.fd.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
        if n < 0 {
            let error = io::Error::last_os_error();
            return match error.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(false),
                _ => Err(error),
            };
        }
        let mut relevant = false;
        let mut tail = &bytes[..n as usize];
        let header = size_of::<libc::inotify_event>();
        while tail.len() >= header {
            // SAFETY: tail holds at least one complete header and read_unaligned needs no alignment.
            let event = unsafe { tail.as_ptr().cast::<libc::inotify_event>().read_unaligned() };
            let len = header + event.len as usize;
            let Some(name) = tail.get(header..len) else {
                return Err(io::Error::other("truncated inotify event"));
            };
            tail = &tail[len..];
            if event.mask & libc::IN_Q_OVERFLOW != 0 {
                changed.extend(self.paths.iter().chain(&self.trees).cloned());
                relevant = true;
            }
            let name = name.split(|b| *b == 0).next().unwrap_or_default();
            if ignored(name) {
                continue;
            }
            if let Some(dirs) = self.dirs.get(&event.wd) {
                for dir in dirs {
                    let path = dir.join(OsStr::from_bytes(name));
                    if let Some(root) = self.trees.iter().find(|root| path.starts_with(root)) {
                        changed.insert(root.clone());
                        relevant = true;
                    } else if self.paths.contains(&path) {
                        changed.insert(path);
                        relevant = true;
                    } else if name.is_empty() || event.mask & libc::IN_ISDIR != 0 {
                        for target in self
                            .paths
                            .iter()
                            .chain(&self.trees)
                            .filter(|target| target.starts_with(&path))
                        {
                            changed.insert(target.clone());
                            relevant = true;
                        }
                    }
                }
            }
        }
        Ok(relevant)
    }

    pub(super) fn changed(&mut self) -> io::Result<BTreeSet<PathBuf>> {
        let mut changed = BTreeSet::new();
        if self.ready(Duration::from_millis(75))? && self.collect(&mut changed)? {
            let start = Instant::now();
            let quiet = Duration::from_millis(30);
            let mut deadline = start + quiet;
            while super::super::listen::stop_count() == 0
                && start.elapsed() < Duration::from_millis(100)
            {
                let wait = deadline.saturating_duration_since(Instant::now());
                if wait.is_zero() || !self.ready(wait)? {
                    break;
                }
                if self.collect(&mut changed)? {
                    deadline = Instant::now() + quiet;
                }
            }
        }
        Ok(changed)
    }
}

#[cfg(target_os = "linux")]
fn ignored(name: &[u8]) -> bool {
    name.starts_with(b".tts-box-dev.")
        || [
            b".ts.tmp".as_slice(),
            b".dev-i",
            b".dev-a",
            b".t",
            b"~",
            b".swp",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

#[cfg(not(target_os = "linux"))]
type Stamp = Option<(std::time::SystemTime, u64)>;

#[cfg(not(target_os = "linux"))]
pub(super) struct WatchSet {
    stamps: std::collections::BTreeMap<PathBuf, Stamp>,
    trees: BTreeSet<PathBuf>,
}

#[cfg(not(target_os = "linux"))]
impl WatchSet {
    pub(super) fn new(paths: BTreeSet<PathBuf>, trees: BTreeSet<PathBuf>) -> io::Result<Self> {
        let watched = paths
            .into_iter()
            .chain(tree_paths(&trees).into_iter().map(|(path, _)| path));
        let stamps = watched
            .map(|path| {
                let initial = stamp(&path);
                (path, initial)
            })
            .collect();
        Ok(Self { stamps, trees })
    }

    pub(super) fn changed(&mut self) -> io::Result<BTreeSet<PathBuf>> {
        std::thread::sleep(Duration::from_millis(75));
        Ok(self
            .stamps
            .iter_mut()
            .filter_map(|(path, prev)| {
                let now = stamp(path);
                (std::mem::replace(prev, now) != now).then(|| {
                    self.trees
                        .iter()
                        .find(|root| path.starts_with(root))
                        .unwrap_or(path)
                        .clone()
                })
            })
            .collect())
    }
}

#[cfg(not(target_os = "linux"))]
fn stamp(path: &std::path::Path) -> Stamp {
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}
