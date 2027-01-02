//! The key to Apollo's memory, and the check that looking through it asks for.
//!
//! The database is encrypted with a key made the first time it is needed
//! and kept in the system's keychain, which is itself locked by the user's
//! login: a copy of the disk, a backup, or another user's account cannot
//! read the memory. Apollo reads the key without asking, so that it can
//! go on remembering in the background. Looking *through* the memory is
//! another matter: the Apollo app asks for the user's login first, by
//! Touch ID or password, with [`authenticate`].

/// What the key is filed under.
#[cfg_attr(windows, allow(dead_code))]
const SERVICE: &str = "org.neo.Apollo";
const ACCOUNT: &str = "memory";
/// What says the memory was unlocked and is to stay so, filed beside it.
const GRANT: &str = "unlocked";

#[cfg_attr(windows, allow(dead_code))]
fn hex(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(key)
}

fn fresh() -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|e| format!("Couldn't make a key: {e}"))?;
    Ok(key)
}

/// The database's key: read from where it is kept, or made and put there.
pub fn database_key() -> Result<[u8; 32], String> {
    if let Some(key) = imp::read(ACCOUNT)? {
        return Ok(key);
    }
    let key = fresh()?;
    imp::write(ACCOUNT, &key)?;
    // Read back, so that a key that was not kept is found out now and not
    // after a database has been made that nothing can open.
    match imp::read(ACCOUNT)? {
        Some(kept) if kept == key => Ok(key),
        _ => Err("The key to Apollo's memory could not be kept.".into()),
    }
}

/// Asks the user to prove they are the computer's owner, by Touch ID or
/// their password, saying `reason`. Blocks until they have answered.
pub fn authenticate(reason: &str) -> Result<(), String> {
    imp::authenticate(reason)
}

/// Brings the check that is waiting to the front, where the system may
/// have put it behind another window. Only Windows does that; elsewhere
/// there is nothing to do.
pub fn bring_check_forward() {
    imp::bring_check_forward();
}

/// What is kept to say that the memory is to stay unlocked: not the key,
/// and good for this key alone, so that one copied from another computer,
/// or left from a key made again, says nothing.
fn grant_for(key: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"org.neo.Apollo stays unlocked\0");
    hash.update(key);
    hash.finalize().into()
}

/// Notes, beside the key in the keychain, that the memory was unlocked
/// and is to stay so, through Apollo quitting and starting again, until
/// [`forget_unlocked`].
pub fn remember_unlocked(key: &[u8; 32]) -> Result<(), String> {
    imp::write(GRANT, &grant_for(key))
}

/// Whether the memory was unlocked and is to stay so, for this key.
pub fn remembered_unlocked(key: &[u8; 32]) -> bool {
    matches!(imp::read(GRANT), Ok(Some(grant)) if grant == grant_for(key))
}

/// Takes away the note that the memory is to stay unlocked.
pub fn forget_unlocked() {
    imp::remove(GRANT);
}

/// A key kept in a file only its owner can read: for systems with no
/// keychain to ask.
#[cfg_attr(any(target_os = "macos", windows), allow(dead_code))]
mod file {
    use super::*;

    /// The file for what is filed under `account`: the key's is `key`.
    pub fn path(account: &str) -> std::path::PathBuf {
        crate::dir().join(if account == ACCOUNT { "key" } else { account })
    }

    pub fn read(account: &str) -> Result<Option<[u8; 32]>, String> {
        Ok(std::fs::read_to_string(path(account)).ok().and_then(|t| unhex(&t)))
    }

    pub fn remove(account: &str) {
        let _ = std::fs::remove_file(path(account));
    }

    pub fn write(account: &str, key: &[u8; 32]) -> Result<(), String> {
        let path = path(account);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        std::io::Write::write_all(&mut options.open(&path).map_err(|e| e.to_string())?, hex(key).as_bytes()).map_err(|e| e.to_string())
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::io::Write;
    use std::process::Stdio;

    /// The login keychain, through the system's own tool. Any app of the
    /// user's may read the item, so that a rebuilt Apollo is not stopped
    /// and asked for the login password every time it starts.
    pub fn read(account: &str) -> Result<Option<[u8; 32]>, String> {
        let out = neo_desktop::command("/usr/bin/security").args(["find-generic-password", "-s", SERVICE, "-a", account, "-w"]).stdin(Stdio::null()).output().map_err(|e| format!("Couldn't ask the keychain: {e}"))?;
        Ok(out.status.success().then(|| unhex(&String::from_utf8_lossy(&out.stdout))).flatten())
    }

    pub fn write(account: &str, key: &[u8; 32]) -> Result<(), String> {
        // Given on the tool's input, not its command line, where other
        // programs could see it.
        let mut tool = neo_desktop::command("/usr/bin/security").arg("-i").stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(|e| format!("Couldn't ask the keychain: {e}"))?;
        let label = if account == ACCOUNT { "Apollo memory" } else { "Apollo memory stays unlocked" };
        let line = format!("add-generic-password -U -A -s {SERVICE} -a {account} -l \"{label}\" -w {}\n", hex(key));
        tool.stdin.take().ok_or("no input")?.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        tool.wait().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn remove(account: &str) {
        let _ = neo_desktop::command("/usr/bin/security").args(["delete-generic-password", "-s", SERVICE, "-a", account]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }

    /// The system puts Touch ID and the password over everything.
    pub fn bring_check_forward() {}

    pub fn authenticate(reason: &str) -> Result<(), String> {
        use block2::RcBlock;
        use objc2::runtime::Bool;
        use objc2_foundation::{NSError, NSString};
        use objc2_local_authentication::{LAContext, LAPolicy};

        // SAFETY: plain calls into LocalAuthentication; the reply block
        // owns what it captures and may be called on any thread.
        unsafe {
            let context = LAContext::new();
            // Touch ID or the watch where there is one, the password otherwise.
            let policy = LAPolicy::DeviceOwnerAuthentication;
            if let Err(e) = context.canEvaluatePolicy_error(policy) {
                return Err(format!("This computer cannot check who you are: {}", e.localizedDescription()));
            }
            let (tx, rx) = std::sync::mpsc::channel::<Result<(), String>>();
            let reply = RcBlock::new(move |ok: Bool, error: *mut NSError| {
                let outcome = if ok.as_bool() {
                    Ok(())
                } else if error.is_null() {
                    Err("Not unlocked.".to_owned())
                } else {
                    Err((*error).localizedDescription().to_string())
                };
                let _ = tx.send(outcome);
            });
            context.evaluatePolicy_localizedReason_reply(policy, &NSString::from_str(reason), &reply);
            rx.recv().unwrap_or_else(|_| Err("Not unlocked.".into()))
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod imp {
    use super::*;
    use std::io::Write;
    use std::process::Stdio;

    fn secret_tool() -> Option<std::path::PathBuf> {
        Some(neo_desktop::fs::tool("secret-tool")).filter(|p| p.is_file())
    }

    /// The desktop's keyring through `secret-tool`, where there is one,
    /// and a file only the user can read where there is not.
    pub fn read(account: &str) -> Result<Option<[u8; 32]>, String> {
        if let Some(tool) = secret_tool()
            && let Ok(out) = neo_desktop::command(tool).args(["lookup", "service", SERVICE, "account", account]).stdin(Stdio::null()).output()
            && let Some(key) = unhex(&String::from_utf8_lossy(&out.stdout))
        {
            return Ok(Some(key));
        }
        file::read(account)
    }

    pub fn write(account: &str, key: &[u8; 32]) -> Result<(), String> {
        let label = if account == ACCOUNT { "Apollo memory" } else { "Apollo memory stays unlocked" };
        if let Some(tool) = secret_tool()
            && let Ok(mut child) = neo_desktop::command(tool).args(["store", "--label", label, "service", SERVICE, "account", account]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()
        {
            let wrote = child.stdin.take().is_some_and(|mut input| input.write_all(hex(key).as_bytes()).is_ok());
            if child.wait().is_ok_and(|s| s.success()) && wrote {
                return Ok(());
            }
        }
        file::write(account, key)
    }

    /// From the keyring and from the file, wherever it was put.
    pub fn remove(account: &str) {
        if let Some(tool) = secret_tool() {
            let _ = neo_desktop::command(tool).args(["clear", "service", SERVICE, "account", account]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
        }
        file::remove(account);
    }

    /// polkit's agent shows its window over everything.
    pub fn bring_check_forward() {}

    /// polkit asks for an administrator's password before running anything
    /// as one; asked to run nothing, that is the check on its own.
    pub fn authenticate(_reason: &str) -> Result<(), String> {
        let pkexec = neo_desktop::fs::tool("pkexec");
        if !pkexec.is_file() {
            return Err("This system has no polkit to check who you are with.".into());
        }
        match neo_desktop::command(pkexec).arg("true").stdin(Stdio::null()).status() {
            Ok(s) if s.success() => Ok(()),
            Ok(_) => Err("Not unlocked.".into()),
            Err(e) => Err(format!("Couldn't ask who you are: {e}")),
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows::Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability};
    use windows::Win32::Foundation::{HLOCAL, HWND, LPARAM, LocalFree};
    use windows::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData};
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::System::WinRT::{IUserConsentVerifierInterop, RO_INIT_MULTITHREADED, RoInitialize};
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, VK_MENU, keybd_event};
    use windows::Win32::UI::WindowsAndMessaging::{EnumWindows, FindWindowW, GW_OWNER, GetForegroundWindow, GetWindow, GetWindowThreadProcessId, IsWindowVisible, SetForegroundWindow};
    use windows::core::{BOOL, HSTRING, PCWSTR, factory, w};
    use windows_future::IAsyncOperation;

    /// What a key locked by the user's login begins with in its file.
    const LOCKED: &str = "dpapi:";

    /// Locks or unlocks `data` with the user's Windows login: what comes
    /// out locked can be read by this user on this computer and no other.
    fn protect(data: &[u8], lock: bool) -> Result<Vec<u8>, String> {
        let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr().cast_mut() };
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: the input is `data`, which outlives the call, and what
        // Windows gives back is copied and then freed as it asks.
        unsafe {
            let done = if lock {
                CryptProtectData(&input, PCWSTR::null(), None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            } else {
                CryptUnprotectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            };
            done.map_err(|e| format!("Windows could not {} the key to Apollo's memory: {e}", if lock { "lock" } else { "unlock" }))?;
            let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            LocalFree(Some(HLOCAL(out.pbData.cast())));
            Ok(bytes)
        }
    }

    /// The key from its file, where it is kept locked by the user's login.
    /// One left there in the open by an earlier Neo is locked when found.
    pub fn read(account: &str) -> Result<Option<[u8; 32]>, String> {
        // Only a key that is not there is no key. One that cannot be read
        // just now must not be taken for that: a new one would be written
        // over it, and nothing could open the memory again.
        let text = match std::fs::read_to_string(file::path(account)) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("The key to Apollo's memory could not be read: {e}")),
        };
        let damaged = || format!("The key to Apollo's memory, {}, is damaged.", file::path(account).display());
        let Some(locked) = text.trim().strip_prefix(LOCKED) else {
            let key = unhex(&text).ok_or_else(damaged)?;
            let _ = write(account, &key);
            return Ok(Some(key));
        };
        if locked.len() % 2 != 0 || !locked.is_ascii() {
            return Err(damaged());
        }
        let Some(bytes) = (0..locked.len() / 2).map(|i| u8::from_str_radix(&locked[i * 2..i * 2 + 2], 16).ok()).collect::<Option<Vec<u8>>>() else { return Err(damaged()) };
        protect(&bytes, false)?.try_into().map(Some).map_err(|_| damaged())
    }

    pub fn write(account: &str, key: &[u8; 32]) -> Result<(), String> {
        let locked: String = protect(key, true)?.iter().map(|b| format!("{b:02x}")).collect();
        let path = file::path(account);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        // Whole before it takes the place of the one before.
        let part = path.with_extension("part");
        std::fs::write(&part, format!("{LOCKED}{locked}")).and_then(|()| std::fs::rename(&part, &path)).map_err(|e| e.to_string())
    }

    pub fn remove(account: &str) {
        file::remove(account);
    }

    /// Apollo's own window on screen, if it has one: a window of this
    /// program's, shown, and owned by no other.
    fn own_window() -> Option<HWND> {
        unsafe extern "system" fn each(window: HWND, found: LPARAM) -> BOOL {
            let mut pid = 0u32;
            // SAFETY: Windows hands over a window that exists for the call,
            // and `found` is the `Option<HWND>` below, alive until EnumWindows returns.
            unsafe {
                GetWindowThreadProcessId(window, Some(&mut pid));
                if pid == GetCurrentProcessId() && IsWindowVisible(window).as_bool() && GetWindow(window, GW_OWNER).is_err() {
                    *(found.0 as *mut Option<HWND>) = Some(window);
                    return BOOL(0);
                }
            }
            BOOL(1)
        }
        let mut found: Option<HWND> = None;
        // SAFETY: the callback only writes to `found`, which outlives the call.
        let _ = unsafe { EnumWindows(Some(each), LPARAM(&mut found as *mut Option<HWND> as isize)) };
        found
    }

    /// Puts `window`, another program's, in front. Windows lets only the
    /// program in front do that, and counts a key just pressed as being
    /// in front; Alt is pressed and let go for it, if it is not held.
    fn to_front(window: HWND) {
        // SAFETY: plain calls into Windows with a window it gave.
        unsafe {
            let alt_up = GetAsyncKeyState(i32::from(VK_MENU.0)) >= 0;
            if alt_up {
                keybd_event(VK_MENU.0 as u8, 0, KEYEVENTF_EXTENDEDKEY, 0);
            }
            let _ = SetForegroundWindow(window);
            if alt_up {
                keybd_event(VK_MENU.0 as u8, 0, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP, 0);
            }
        }
    }

    /// Windows Hello's window, where it is up: "Windows Security".
    fn hello_window() -> Option<HWND> {
        // SAFETY: looked for by the name of its kind of window, which Windows only reads.
        unsafe { FindWindowW(w!("Credential Dialog Xaml Host"), PCWSTR::null()).ok().filter(|w| !w.is_invalid()) }
    }

    pub fn bring_check_forward() {
        if let Some(window) = hello_window() {
            to_front(window);
        }
    }

    /// Windows Hello: a face, a finger or the PIN, asked for by Windows
    /// itself over Apollo's window.
    ///
    /// Windows puts its window over the one it is given. Given whatever
    /// happened to be in front, as it once was, it came up behind, or only
    /// when the camera had given up on a face: so the window given is
    /// Apollo's own, waited for a moment if it is only just opening, and
    /// Windows Hello's is then brought to the front.
    pub fn authenticate(reason: &str) -> Result<(), String> {
        let asked = || -> windows::core::Result<Result<(), String>> {
            // SAFETY: plain calls into Windows, on a thread it has been told of.
            unsafe {
                // More than once on a thread does no harm.
                let _ = RoInitialize(RO_INIT_MULTITHREADED);
                if UserConsentVerifier::CheckAvailabilityAsync()?.join()? != UserConsentVerifierAvailability::Available {
                    return Ok(Err("Windows Hello is not set up. Set a PIN in Windows Settings, under Accounts and Sign-in options, and Apollo can check who you are.".into()));
                }
                let mut owner = own_window();
                for _ in 0..30 {
                    if owner.is_some() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    owner = own_window();
                }
                let owner = owner.unwrap_or_else(|| GetForegroundWindow());
                to_front(owner);
                let interop = factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
                let answer: IAsyncOperation<UserConsentVerificationResult> = interop.RequestVerificationForWindowAsync(owner, &HSTRING::from(reason))?;
                // Its window takes a moment to come up; it is brought to
                // the front as soon as it is there.
                let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let watching = done.clone();
                std::thread::spawn(move || {
                    for _ in 0..50 {
                        if watching.load(std::sync::atomic::Ordering::Relaxed) {
                            return;
                        }
                        if let Some(window) = hello_window() {
                            to_front(window);
                            return;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                });
                let verified = answer.join();
                done.store(true, std::sync::atomic::Ordering::Relaxed);
                Ok(if verified? == UserConsentVerificationResult::Verified { Ok(()) } else { Err("Not unlocked.".into()) })
            }
        };
        asked().unwrap_or_else(|e| Err(format!("Couldn't ask who you are: {e}")))
    }

    #[test]
    fn what_the_login_locks_it_unlocks_and_nothing_else_does() {
        let key: [u8; 32] = std::array::from_fn(|i| (i * 5) as u8);
        let locked = protect(&key, true).unwrap();
        assert!(locked.len() > key.len() && !locked.windows(32).any(|w| w == key), "not the key in the open");
        assert_eq!(protect(&locked, false).unwrap(), key);
        assert!(protect(&key, false).is_err(), "what was never locked is not unlocked");
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use super::*;

    pub fn read(account: &str) -> Result<Option<[u8; 32]>, String> {
        file::read(account)
    }

    pub fn write(account: &str, key: &[u8; 32]) -> Result<(), String> {
        file::write(account, key)
    }

    pub fn remove(account: &str) {
        file::remove(account);
    }

    pub fn bring_check_forward() {}

    pub fn authenticate(_reason: &str) -> Result<(), String> {
        Err("Checking who you are is not there yet on this system.".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_written_as_text_and_read_back() {
        let key: [u8; 32] = std::array::from_fn(|i| (i * 7) as u8);
        assert_eq!(hex(&key).len(), 64);
        assert_eq!(unhex(&format!(" {}\n", hex(&key))), Some(key));
        assert_eq!((unhex(""), unhex("zz"), unhex(&"g".repeat(64)), unhex(&"0".repeat(63))), (None, None, None, None));
        // Two made are not the same, and not nothing.
        let (a, b) = (fresh().unwrap(), fresh().unwrap());
        assert!(a != b && a != [0; 32]);
    }

    #[test]
    fn what_says_it_stays_unlocked_is_not_the_key_and_fits_one_key_only() {
        let (a, b) = (fresh().unwrap(), fresh().unwrap());
        assert_eq!(grant_for(&a), grant_for(&a), "the same for the same key");
        assert_ne!(grant_for(&a), grant_for(&b), "another key's says nothing");
        assert_ne!(grant_for(&a), a, "not the key itself");
    }
}

#[cfg(test)]
mod probe {
    /// By hand: makes the real key in the keychain if it is not there, and
    /// reads it back. `cargo test -p neo-apollo-core real_key -- --ignored`
    #[test]
    #[ignore]
    fn the_real_key_is_kept_and_read_back() {
        let first = super::database_key().unwrap();
        assert_eq!(super::database_key().unwrap(), first, "the same key every time");
        assert_ne!(first, [0; 32]);
    }

    /// By hand: notes in the keychain that the memory stays unlocked,
    /// reads it back, and takes it away again.
    /// `cargo test -p neo-apollo-core real_grant -- --ignored`
    #[test]
    #[ignore]
    fn the_real_grant_is_kept_read_and_forgotten() {
        let key = super::database_key().unwrap();
        super::forget_unlocked();
        assert!(!super::remembered_unlocked(&key));
        super::remember_unlocked(&key).unwrap();
        assert!(super::remembered_unlocked(&key), "kept");
        assert!(!super::remembered_unlocked(&[7; 32]), "for this key alone");
        super::forget_unlocked();
        assert!(!super::remembered_unlocked(&key), "and forgotten");
    }
}
