use zeek_record_derive::IntoRecord;

#[derive(IntoRecord)]
#[zeek_record("dns_soa")]
struct Soa {
    serial: u32,
    refresh: u32,
}

fn main() {
    let soa = Soa {
        serial: 1,
        refresh: 300,
    };
    let val: zeek_ffi::Val = soa.into();
    match val {
        zeek_ffi::Val::Record(_, fields) => {
            assert_eq!(fields.len(), 2);
            assert!(fields.iter().any(|(k, _)| k == "serial"));
            assert!(fields.iter().any(|(k, _)| k == "refresh"));
        }
        _ => panic!("expected Record"),
    }
}
