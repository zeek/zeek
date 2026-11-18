use std::cell::RefCell;

use zeek_ffi::AnalyzerHandle;
use zeek_ffi::Val;
use zeek_ffi::support::{
    ValBuilder, ValPtrVector, event_handler_exists, event_registry_lookup_event_arg_type,
};

pub trait AnalyzerEvent: Copy {
    const COUNT: usize;
    fn index(self) -> usize;
    fn name(self) -> &'static str;
}

pub enum Weird {
    Simple(&'static str),
    WithData(&'static str, String),
    Limit(&'static str, usize, usize),
}

pub trait Analyzer<'a> {
    type Event: AnalyzerEvent;
    type Violation: Into<&'static str>;
    type Weird: Into<Weird>;

    fn handle(&mut self) -> &mut AnalyzerHandle<'a>;

    fn weird(&mut self, w: Self::Weird) {
        match w.into() {
            Weird::Simple(name) => self.handle().weird(name, ""),
            Weird::WithData(name, addl) => self.handle().weird(name, &addl),
            Weird::Limit(name, total, limit) => {
                self.handle().limit_reached_weird(name, total, limit);
            }
        }
    }

    fn violation(&mut self, v: Self::Violation) {
        self.handle().violation(v.into());
    }

    fn confirm(&mut self) {
        self.handle().confirm();
    }
}

#[macro_export]
macro_rules! enqueue {
    ($handle:expr, $event:expr, [$($arg:expr),* $(,)?] $(,)?) => {
        if $crate::has_handler($event) {
            let args = [$($arg),*];
            $crate::enqueue_event(&mut $handle, $event, args);
        }
    };
}

#[doc(hidden)]
pub fn has_handler<E: AnalyzerEvent>(event: E) -> bool {
    thread_local! {
        static CACHE: RefCell<Vec<Option<bool>>> = const { RefCell::new(Vec::new()) };
    }
    CACHE.with(|cache| {
        let mut v = cache.borrow_mut();
        let idx = event.index();
        if v.len() <= idx {
            v.resize(idx + 1, None);
        }
        *v[idx].get_or_insert_with(|| event_handler_exists(event.name()))
    })
}

#[doc(hidden)]
pub fn enqueue_event<E: AnalyzerEvent, const N: usize>(
    handle: &mut AnalyzerHandle<'_>,
    event: E,
    args: [&Val<'_>; N],
) {
    let mut v = ValPtrVector::make(1 + N);
    v.pin_mut().push(handle.conn_val());
    for (i, val) in args.iter().enumerate() {
        let ty = event_registry_lookup_event_arg_type(event.name(), i + 1).expect("event arg type");
        let mut builder = ValBuilder::make(ty);
        val.build(builder.pin_mut()).expect("val build");
        builder.pin_mut().finish_into(v.pin_mut());
    }
    handle.enqueue_conn_event(event.name(), v);
}
