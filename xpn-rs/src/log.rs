use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

static LEVEL: AtomicU8 = AtomicU8::new(0);
static MACHINE: AtomicBool = AtomicBool::new(false);

pub fn set_level(level: u8) {
    LEVEL.store(level, Ordering::Relaxed);
}

pub fn set_machine(machine: bool) {
    MACHINE.store(machine, Ordering::Relaxed);
}

pub fn machine() -> bool {
    MACHINE.load(Ordering::Relaxed)
}

pub fn is_verbose() -> bool {
    LEVEL.load(Ordering::Relaxed) >= 1
}

pub fn is_debug() -> bool {
    LEVEL.load(Ordering::Relaxed) >= 2
}

pub fn info(message: String) {
    if machine() {
        eprintln!("{}", message);
    } else {
        println!("{}", message);
    }
}

pub fn warn(message: String) {
    eprintln!("[warn] {}", message);
}

pub fn verbose(msg: &str) {
    if is_verbose() {
        eprintln!("  [v] {}", msg);
    }
}

pub fn trace(msg: &str) {
    if is_debug() {
        eprintln!("  [d] {}", msg);
    }
}

pub fn debug_error(msg: &str) {
    if is_debug() {
        eprintln!("  [d] 错误上下文: {}", msg);
        let text = format!("{:?}", std::backtrace::Backtrace::force_capture());
        for line in text.lines().take(20) {
            eprintln!("  [d]   {}", line);
        }
    }
}

#[macro_export]
macro_rules! info {
    ($($argument:tt)*) => {
        $crate::log::info(format!($($argument)*))
    };
}

#[macro_export]
macro_rules! warn {
    ($($argument:tt)*) => {
        $crate::log::warn(format!($($argument)*))
    };
}
