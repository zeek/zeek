use zeek_record_derive::IntoRecord;

#[derive(IntoRecord)]
#[zeek_record("dns_test")]
struct Test {
    #[zeek(rename = "TTL")]
    ttl: u32,
}

fn main() {
    let t = Test { ttl: 60 };
    let val: zeek_ffi::Val = t.into();
    match val {
        zeek_ffi::Val::Record(_, fields) => {
            assert!(fields.iter().any(|(k, _)| k == "TTL"));
            assert!(!fields.iter().any(|(k, _)| k == "ttl"));
        }
        _ => panic!("expected Record"),
    }
}
