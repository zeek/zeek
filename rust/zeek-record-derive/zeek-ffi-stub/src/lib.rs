//! Minimal stub for `zeek-ffi` used by `zeek-record-derive` tests and
//! doctests. The real `zeek-ffi` crate contains C++ FFI symbols that only
//! resolve when linked into Zeek, so tests use this stand-in instead.

pub mod types {
    pub struct TypeId(#[allow(dead_code)] String);

    impl TypeId {
        #[must_use]
        pub fn new(s: &str) -> Self {
            Self(s.to_string())
        }
    }
}

pub enum Val<'a> {
    Bool(bool),
    Record(types::TypeId, Vec<(std::borrow::Cow<'a, str>, Val<'a>)>),
}

impl From<bool> for Val<'_> {
    fn from(v: bool) -> Self {
        Val::Bool(v)
    }
}

impl From<u16> for Val<'_> {
    fn from(_v: u16) -> Self {
        Val::Bool(false)
    }
}

impl From<u32> for Val<'_> {
    fn from(_v: u32) -> Self {
        Val::Bool(false)
    }
}
