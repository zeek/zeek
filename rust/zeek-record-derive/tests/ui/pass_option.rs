use zeek_record_derive::IntoRecord;

#[derive(IntoRecord)]
#[zeek_record("dns_test")]
struct Test {
    always: u32,
    maybe: Option<u32>,
}

fn main() {
    let with = Test {
        always: 1,
        maybe: Some(2),
    };
    let val: zeek_ffi::Val = with.into();
    match val {
        zeek_ffi::Val::Record(_, fields) => {
            assert_eq!(fields.len(), 2);
            assert!(fields.iter().any(|(k, _)| k == "always"));
            assert!(fields.iter().any(|(k, _)| k == "maybe"));
        }
        _ => panic!("expected Record"),
    }

    let without = Test {
        always: 1,
        maybe: None,
    };
    let val: zeek_ffi::Val = without.into();
    match val {
        zeek_ffi::Val::Record(_, fields) => {
            assert_eq!(fields.len(), 1);
            assert!(fields.iter().any(|(k, _)| k == "always"));
            assert!(!fields.iter().any(|(k, _)| k == "maybe"));
        }
        _ => panic!("expected Record"),
    }
}
