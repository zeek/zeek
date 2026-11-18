use zeek_record_derive::IntoRecord;

#[derive(IntoRecord)]
#[zeek_record("dns_test")]
struct Test {
    keep: u32,
    #[zeek(skip)]
    _internal: bool,
}

fn main() {
    let t = Test {
        keep: 1,
        _internal: true,
    };
    let val: zeek_ffi::Val = t.into();
    match val {
        zeek_ffi::Val::Record(_, fields) => {
            assert_eq!(fields.len(), 1);
            assert!(fields.iter().any(|(k, _)| k == "keep"));
        }
        _ => panic!("expected Record"),
    }
}
