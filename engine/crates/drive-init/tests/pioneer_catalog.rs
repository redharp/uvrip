use uvrip_drive_init::pioneer::{catalog, PioneerIdentityError};

#[test]
fn source_programs_cannot_disagree_with_scsi_transfer_lengths() {
    let entry = catalog::by_id("bdr-s12u-1.02-adef0f17").unwrap();
    for (bad, kind) in [(0, "cold"), (1, "warm"), (2, "trigger")] {
        let mut lengths = [1248, 1856, 16];
        lengths[bad] += 1;
        let result = catalog::PreparedCatalogPayloads::from_unpinned(
            entry,
            vec![0; lengths[0]],
            vec![0; lengths[1]],
            vec![0; lengths[2]],
        );
        assert!(matches!(result,
            Err(catalog::CatalogPreparationError::SourceLength { kind: rejected, .. })
            if rejected == kind));
    }
}

#[test]
fn slimtype_oem_identity_passes_prefix_validation_but_requires_a_matching_sample() {
    let mut inquiry = [0u8; 96];
    inquiry[0] = 0x05;
    inquiry[8..36].copy_from_slice(b"SlimtypeEB1             HLE2");
    inquiry[36..48].copy_from_slice(b" 20/06/15   ");

    let mut f1 = [b' '; 48];
    f1[16..24].copy_from_slice(b"SAT 8A10");
    f1[32..40].copy_from_slice(b"GENERAL ");

    assert!(matches!(
        catalog::CatalogIdentity::from_responses(&inquiry, &f1, &[0; 164]),
        Err(PioneerIdentityError::SelectorMismatch)
    ));
    f1[16] ^= 1;
    assert!(matches!(
        catalog::CatalogIdentity::from_responses(&inquiry, &f1, &[0; 164]),
        Err(PioneerIdentityError::FirmwareMismatch)
    ));
}
