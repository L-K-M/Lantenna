//! Process resource limits the scanner depends on.
//!
//! A GUI application on macOS starts with a soft open-file limit of 256.
//! Opening many probe sockets at once then fails with EMFILE, which the
//! probe loop would otherwise report as a closed port. Raise the soft limit
//! to the hard limit or 4096, whichever is smaller, before scanning.

#[cfg(unix)]
mod unix {
    use std::sync::OnceLock;

    #[repr(C)]
    struct RLimit {
        rlim_cur: u64,
        rlim_max: u64,
    }

    extern "C" {
        fn getrlimit(resource: i32, limit: *mut RLimit) -> i32;
        fn setrlimit(resource: i32, limit: *const RLimit) -> i32;
    }

    #[cfg(target_os = "linux")]
    const RLIMIT_NOFILE: i32 = 7;
    #[cfg(target_os = "macos")]
    const RLIMIT_NOFILE: i32 = 8;

    const MAX_SOFT_LIMIT: u64 = 4096;

    fn desired_limit(hard: u64) -> u64 {
        hard.min(MAX_SOFT_LIMIT)
    }

    pub(super) fn ensure() -> Option<u64> {
        static RESULT: OnceLock<Option<u64>> = OnceLock::new();
        *RESULT.get_or_init(|| unsafe {
            let mut current = RLimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if getrlimit(RLIMIT_NOFILE, &mut current) != 0 {
                log::warn!("could not read the open-file limit");
                return None;
            }

            let wanted = desired_limit(current.rlim_max);
            if current.rlim_cur < wanted {
                let old = current.rlim_cur;
                let updated = RLimit {
                    rlim_cur: wanted,
                    rlim_max: current.rlim_max,
                };
                if setrlimit(RLIMIT_NOFILE, &updated) != 0 {
                    log::warn!(
                        "could not raise the open-file limit from {} to {}",
                        old,
                        wanted
                    );
                    return Some(current.rlim_cur);
                }
                current.rlim_cur = wanted;
                log::info!(
                    "open-file limit raised from {} to {}",
                    old,
                    current.rlim_cur
                );
            }

            Some(current.rlim_cur)
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn desired_limit_never_exceeds_the_hard_limit_or_4096() {
            assert_eq!(desired_limit(1024), 1024);
            assert_eq!(desired_limit(4096), 4096);
            assert_eq!(desired_limit(u64::MAX), 4096);
        }

        #[test]
        fn reads_the_current_soft_limit() {
            assert!(ensure().is_some());
        }
    }
}

#[cfg(unix)]
pub(super) fn ensure() -> Option<u64> {
    unix::ensure()
}

#[cfg(not(unix))]
pub(super) fn ensure() -> Option<u64> {
    None
}
