use zeek_record_derive::IntoRecord;

#[derive(IntoRecord)]
struct Test {
    x: u32,
}

fn main() {}
