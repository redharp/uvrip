//! Structured diagnostic events for the engine crates.
//!
//! A front end installs a [`Sink`] on the thread that runs a scan or rip. Engine
//! code calls [`emit`] with a stable event name and typed fields. With no sink
//! installed an event costs one thread-local read, so call sites stay in release
//! builds. Events never carry key material or key file paths.
#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;

/// Severity of one event. `Debug` events are high-volume detail for log files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    /// Parses a level name, ignoring ASCII case.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "debug" | "trace" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "warn" | "warning" => Some(Self::Warn),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

/// One typed field value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    U64(u64),
    I64(i64),
    F64(f64),
    Bool(bool),
    Str(String),
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::U64(value) => write!(f, "{value}"),
            Self::I64(value) => write!(f, "{value}"),
            Self::F64(value) => write!(f, "{value:.3}"),
            Self::Bool(value) => write!(f, "{value}"),
            Self::Str(value) => f.write_str(value),
        }
    }
}

macro_rules! value_from {
    ($($source:ty => $variant:ident as $target:ty),* $(,)?) => {
        $(impl From<$source> for Value {
            fn from(value: $source) -> Self {
                Self::$variant(<$target>::from(value))
            }
        })*
    };
}

value_from! {
    u64 => U64 as u64, u32 => U64 as u64, u16 => U64 as u64, u8 => U64 as u64,
    i64 => I64 as i64, i32 => I64 as i64,
    f64 => F64 as f64, bool => Bool as bool,
    String => Str as String, &str => Str as String,
}

impl From<usize> for Value {
    fn from(value: usize) -> Self {
        Self::U64(value as u64)
    }
}

/// One diagnostic event. `name` is a stable `snake_case` identifier for machines;
/// `message` is the same fact for a person.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub level: Level,
    pub name: &'static str,
    pub message: String,
    pub fields: Vec<(&'static str, Value)>,
}

impl Event {
    /// Returns the field named `key`.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&Value> {
        self.fields
            .iter()
            .find_map(|(name, value)| (*name == key).then_some(value))
    }
}

/// Receives events from the thread it is installed on.
pub trait Sink: Send + Sync {
    /// Latest optical command for live displays. Hundreds of reads per second
    /// should not create log records or evict errors from diagnostic history.
    fn optical_read(&self, _lba: u64, _count: u32, _disc_sectors: u64, _retry_lba: Option<u64>) {}

    /// Recovery can end without another optical command to clear the marker.
    fn optical_retry_ended(&self) {}

    /// Lowest level this sink wants. Call sites skip building cheaper events.
    fn min_level(&self) -> Level {
        Level::Debug
    }

    fn record(&self, event: &Event);
}

thread_local! {
    static SINK: RefCell<Option<Arc<dyn Sink>>> = const { RefCell::new(None) };
}

/// Restores the previous sink when dropped.
pub struct SinkGuard {
    previous: Option<Arc<dyn Sink>>,
}

impl Drop for SinkGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        let _ = SINK.try_with(|slot| *slot.borrow_mut() = previous);
    }
}

/// Routes this thread's events to `sink` until the guard drops.
#[must_use = "the sink is removed when the guard drops"]
pub fn install(sink: Arc<dyn Sink>) -> SinkGuard {
    let previous = SINK.with(|slot| slot.borrow_mut().replace(sink));
    SinkGuard { previous }
}

/// Returns this thread's sink so a worker thread can [`install`] the same one.
#[must_use]
pub fn current() -> Option<Arc<dyn Sink>> {
    SINK.try_with(|slot| slot.borrow().clone()).ok().flatten()
}

/// Reports whether an event at `level` would reach a sink on this thread.
#[must_use]
pub fn enabled(level: Level) -> bool {
    SINK.try_with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|sink| level >= sink.min_level())
    })
    .unwrap_or(false)
}

/// Sends one event to this thread's sink, if any.
pub fn emit(
    level: Level,
    name: &'static str,
    message: impl Into<String>,
    fields: Vec<(&'static str, Value)>,
) {
    let Some(sink) = current() else {
        return;
    };
    if level < sink.min_level() {
        return;
    }
    sink.record(&Event {
        level,
        name,
        message: message.into(),
        fields,
    });
}

/// Emits an event. Arguments are not evaluated unless a sink wants the level.
///
/// ```
/// use uvrip_diag::{event, Level};
/// event!(Level::Warn, "read_retry", "retrying sector", lba = 42_u64, attempt = 2_u32);
/// ```
#[macro_export]
macro_rules! event {
    ($level:expr, $name:expr, $message:expr $(, $key:ident = $value:expr)* $(,)?) => {
        if $crate::enabled($level) {
            $crate::emit(
                $level,
                $name,
                $message,
                vec![$((stringify!($key), $crate::Value::from($value))),*],
            );
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Collect {
        min: Option<Level>,
        events: Mutex<Vec<Event>>,
    }

    impl Sink for Collect {
        fn min_level(&self) -> Level {
            self.min.unwrap_or(Level::Debug)
        }

        fn record(&self, event: &Event) {
            self.events.lock().unwrap().push(event.clone());
        }
    }

    #[test]
    fn events_reach_only_the_installed_sink_and_nesting_restores_the_outer_one() {
        event!(Level::Error, "dropped", "no sink installed");
        let outer = Arc::new(Collect::default());
        let inner = Arc::new(Collect::default());
        {
            let _outer = install(outer.clone());
            event!(Level::Info, "first", "to outer", lba = 7_u64);
            {
                let _inner = install(inner.clone());
                event!(Level::Info, "second", "to inner");
            }
            event!(Level::Info, "third", "to outer again", ok = true);
        }
        event!(Level::Error, "dropped", "sink removed");

        let outer = outer.events.lock().unwrap();
        assert_eq!(
            outer.iter().map(|event| event.name).collect::<Vec<_>>(),
            ["first", "third"]
        );
        assert_eq!(outer[0].field("lba"), Some(&Value::U64(7)));
        assert_eq!(inner.events.lock().unwrap().len(), 1);
    }

    #[test]
    fn min_level_skips_field_evaluation() {
        let sink = Arc::new(Collect {
            min: Some(Level::Warn),
            ..Collect::default()
        });
        let _guard = install(sink.clone());
        let mut evaluated = false;
        event!(
            Level::Debug,
            "skipped",
            "below threshold",
            flag = {
                evaluated = true;
                true
            }
        );
        event!(Level::Warn, "kept", "at threshold");
        assert!(!evaluated);
        assert_eq!(sink.events.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_worker_thread_can_share_the_callers_sink() {
        let sink = Arc::new(Collect::default());
        let _guard = install(sink.clone());
        let shared = current().expect("sink installed");
        std::thread::spawn(move || {
            let _guard = install(shared);
            event!(Level::Info, "worker", "from another thread");
        })
        .join()
        .unwrap();
        assert_eq!(sink.events.lock().unwrap()[0].name, "worker");
    }
}
