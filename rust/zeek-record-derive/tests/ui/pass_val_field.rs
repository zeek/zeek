use zeek_record_derive::IntoRecord;

#[derive(IntoRecord)]
#[zeek_record("dns_test")]
struct Test {
    count: u16,
    #[zeek(val)]
    nested: zeek_ffi::Val<'static>,
}

fn main() {
    let t = Test {
        count: 42,
        nested: zeek_ffi::Val::Bool(true),
    };
    let val: zeek_ffi::Val = t.into();
    match val {
        zeek_ffi::Val::Record(_, fields) => {
            assert_eq!(fields.len(), 2);
        }
        _ => panic!("expected Record"),
    }
}
