// Sektora staff build (SektoNovaConnectPersonel, D-031), copied to src/sektora_staff.rs by client/prepare.py.
//
// The customer build keeps the attended flow (consent click + operator gate, sektora_gate.rs). The staff build
// lets Sektora staff reach their own computers unattended, so the login itself must carry the protection:
// a permanent password (min length compiled into hbb_common) and 2FA must be set up before any connection
// is accepted, and repeated wrong passwords or 2FA codes from any address lock remote access for a while.
use hbb_common::config::Config;
use std::{
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

// Filled by client/prepare.py: true only for --build staff.
pub const STAFF: bool = @SEKTORA_STAFF@;

pub const LOCKED_MSG: &str = "Remote access is locked after too many wrong attempts, try again in 30 minutes";
const NO_PASSWORD_MSG: &str = "Set a permanent password on this computer before connecting";
const NO_2FA_MSG: &str = "Turn on 2FA on this computer before connecting";

const MAX_FAILURES: usize = 5;
const WINDOW: Duration = Duration::from_secs(30 * 60);
const LOCK: Duration = Duration::from_secs(30 * 60);

#[derive(Default)]
struct Failures {
    at: Vec<Instant>,
    locked_until: Option<Instant>,
}

static FAILURES: Mutex<Failures> = Mutex::new(Failures {
    at: Vec::new(),
    locked_until: None,
});

/// Ok when a staff login may go on to the password (and then 2FA) check; Err carries the message for the peer.
pub fn admit() -> Result<(), &'static str> {
    if locked() {
        return Err(LOCKED_MSG);
    }
    if !Config::has_permanent_password() {
        return Err(NO_PASSWORD_MSG);
    }
    if crate::auth_2fa::get_2fa(None).is_none() {
        return Err(NO_2FA_MSG);
    }
    Ok(())
}

pub fn locked() -> bool {
    is_locked(&mut state(), Instant::now())
}

/// Counts a wrong password or 2FA code, whatever address it came from. True when this failure turns the lock on.
pub fn record_failure() -> bool {
    record(&mut state(), Instant::now())
}

fn state() -> MutexGuard<'static, Failures> {
    // A poisoned lock still holds a valid failure list; keep counting rather than opening the door.
    FAILURES.lock().unwrap_or_else(|e| e.into_inner())
}

fn is_locked(f: &mut Failures, now: Instant) -> bool {
    match f.locked_until {
        Some(until) if now < until => true,
        Some(_) => {
            f.locked_until = None;
            false
        }
        None => false,
    }
}

fn record(f: &mut Failures, now: Instant) -> bool {
    if is_locked(f, now) {
        return false;
    }
    f.at.retain(|t| now.duration_since(*t) < WINDOW);
    f.at.push(now);
    if f.at.len() >= MAX_FAILURES {
        f.at.clear();
        f.locked_until = Some(now + LOCK);
        return true;
    }
    false
}

#[cfg(test)]
mod sektora_staff_tests {
    use super::*;

    #[test]
    fn five_failures_within_the_window_lock_for_thirty_minutes() {
        let mut f = Failures::default();
        let t0 = Instant::now();
        for i in 0..4 {
            assert!(!record(&mut f, t0 + Duration::from_secs(60 * i)));
        }
        assert!(!is_locked(&mut f, t0 + Duration::from_secs(300)));
        assert!(record(&mut f, t0 + Duration::from_secs(300)));
        assert!(is_locked(&mut f, t0 + Duration::from_secs(300 + 29 * 60)));
        assert!(!is_locked(&mut f, t0 + Duration::from_secs(300 + 30 * 60)));
    }

    #[test]
    fn failures_older_than_the_window_do_not_count() {
        let mut f = Failures::default();
        let t0 = Instant::now();
        for i in 0..4 {
            record(&mut f, t0 + Duration::from_secs(i));
        }
        assert!(!record(&mut f, t0 + WINDOW + Duration::from_secs(10)));
        assert!(!is_locked(&mut f, t0 + WINDOW + Duration::from_secs(10)));
    }

    #[test]
    fn staff_flag_matches_the_compiled_in_app_name() {
        let settings: serde_json::Value = serde_json::from_str(include_str!("sektora_settings.json")).unwrap();
        let expected = if STAFF { "SektoNovaConnectPersonel" } else { "SektoNovaConnect" };
        assert_eq!(settings["app-name"], expected);
        let approve = &settings["override-settings"]["approve-mode"];
        assert_eq!(approve, if STAFF { "password" } else { "click" });
        // D-037: hbb_common derives the staff ID from the same flag.
        assert_eq!(STAFF, hbb_common::config::SEKTORA_STAFF);
    }

    #[test]
    fn staff_id_differs_from_the_customer_id_on_the_same_computer() {
        use hbb_common::config::sektora_staff_id;
        for mac_id in [0u32, 1, 123_456_789, 98_765_432, 0x1FFF_FFFF] {
            let staff = sektora_staff_id(mac_id);
            assert_ne!(staff, mac_id);
            assert!(staff <= 0x1FFF_FFFF);
            assert_eq!(staff, sektora_staff_id(mac_id));
        }
    }

    #[test]
    fn old_staff_installs_move_off_the_mac_id_once() {
        use hbb_common::config::{sektora_staff_id, sektora_staff_id_upgrade};
        let mac_id = 123_456_789u32;
        let new_id = sektora_staff_id(mac_id).to_string();
        assert_eq!(sektora_staff_id_upgrade("123456789", Some(mac_id)), Some(new_id.clone()));
        assert_eq!(sektora_staff_id_upgrade(&new_id, Some(mac_id)), None);
        assert_eq!(sektora_staff_id_upgrade("1234567890", Some(mac_id)), None);
        assert_eq!(sektora_staff_id_upgrade("123456789", None), None);
    }
}
