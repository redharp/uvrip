use uvrip_testgen::udf250::write_descriptor_tag;
use uvrip_udf::{descriptors::parse_fsd, TAG_FSD};

#[test]
fn logical_volume_identifier_ends_before_the_file_set_charset() {
    let mut descriptor = [0u8; 512];
    descriptor[112..119].copy_from_slice(b"\x08VOLUME");
    descriptor[239] = 7;
    // A populated charset exposes an off-by-four read into the next field.
    descriptor[241..264].copy_from_slice(b"OSTA Compressed Unicode");
    descriptor[304..308].copy_from_slice(b"\x08SET");
    descriptor[335] = 4;
    write_descriptor_tag(&mut descriptor, TAG_FSD, 320, 496);
    let fsd = parse_fsd(&descriptor, 320).unwrap();
    assert_eq!(fsd.logical_volume_identifier, "VOLUME");
    assert_eq!(fsd.file_set_identifier, "SET");
}
