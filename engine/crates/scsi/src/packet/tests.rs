use super::*;

const INQUIRY: &[u8] = &[0x12, 0, 0, 0, 96, 0];
const FIRMWARE_DATE: &[u8] = &[0x46, 0, 1, 0x0c, 0, 0, 0, 0, 28, 0];
const READ_BUFFER: &[u8] = &[0x3c, 1, 0x44, 0, 0, 0, 0, 0, 64, 0];

fn request<'a>(cdb: &'static [u8], transfer: DataTransfer<'a>) -> ScsiRequest<'a> {
    ScsiRequest {
        cdb,
        transfer,
        timeout: Duration::from_secs(30),
    }
}

#[test]
fn pioneer_ready_poll_uses_a_read_only_session_without_data_transfer() {
    use uvrip_drive_init::{pioneer::wait_unit_ready, scsi::ScsiTransport};

    struct ReadOnly;
    impl ScsiTransport for ReadOnly {
        type Error = io::Error;

        fn execute(&mut self, request: ScsiRequest<'_>) -> io::Result<ScsiResponse> {
            let mut packet = PassThroughPacket::new(AccessMode::ReadOnly, &request)?;
            assert_eq!(packet.buffer[DIRECTION_OFFSET], DATA_UNSPECIFIED);
            assert!(request.timeout <= Duration::from_secs(1));
            packet.buffer_mut()[SENSE_LENGTH_OFFSET] = 0;
            packet.decode(HEADER_SIZE)
        }
    }
    wait_unit_ready(
        &mut ReadOnly,
        &false.into(),
        Duration::from_secs(1),
        Duration::ZERO,
    )
    .unwrap();
}

#[test]
fn discovery_allows_lg_identity_and_rejects_runtime_commands() {
    for cmd in [
        request(INQUIRY, DataTransfer::Read(96)),
        request(FIRMWARE_DATE, DataTransfer::Read(28)),
    ] {
        PassThroughPacket::new(AccessMode::ReadOnly, &cmd).unwrap();
    }

    for cmd in [
        request(READ_BUFFER, DataTransfer::Read(64)),
        request(INQUIRY, DataTransfer::Write(&[0; 96])),
        request(INQUIRY, DataTransfer::Write(&[])),
        request(INQUIRY, DataTransfer::Read(95)),
        request(&[0x12, 0, 0, 0, 96], DataTransfer::Read(96)),
        request(&[0x12, 0, 0, 0, 96, 0x80], DataTransfer::Read(96)),
    ] {
        assert!(matches!(
            PassThroughPacket::new(AccessMode::ReadOnly, &cmd),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    PassThroughPacket::new(
        AccessMode::ReadWrite,
        &request(READ_BUFFER, DataTransfer::Read(64)),
    )
    .unwrap();
}

#[test]
fn reserved_discovery_allows_pioneer_identity_and_keeps_read_only_standard() {
    PassThroughPacket::new(
        AccessMode::Discovery,
        &request(INQUIRY, DataTransfer::Read(96)),
    )
    .unwrap();
    PassThroughPacket::new(
        AccessMode::Discovery,
        &request(FIRMWARE_DATE, DataTransfer::Read(28)),
    )
    .unwrap();

    for cmd in [
        request(
            &[0x3c, 2, 0xf1, 0, 0, 0, 0, 0, 48, 0],
            DataTransfer::Read(48),
        ),
        request(
            &[0x3c, 2, 0xb0, 0, 0, 4, 0, 0, 164, 0],
            DataTransfer::Read(164),
        ),
        request(
            &[0x3c, 2, 0xb0, 0x50, 0, 0, 0, 0, 164, 0],
            DataTransfer::Read(164),
        ),
    ] {
        let mut packet = PassThroughPacket::new(AccessMode::Discovery, &cmd).unwrap();
        assert_eq!(packet.buffer_mut()[DIRECTION_OFFSET], DATA_IN);
        assert!(matches!(
            PassThroughPacket::new(AccessMode::ReadOnly, &cmd),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    let map = request(
        &[0x3b, 2, 0x41, 0xa5, 0xaa, 0xaa, 0, 0, 0, 0],
        DataTransfer::Write(&[]),
    );
    let mut packet = PassThroughPacket::new(AccessMode::Discovery, &map).unwrap();
    assert_eq!(packet.buffer_mut()[DIRECTION_OFFSET], DATA_UNSPECIFIED);
    assert_eq!(
        u32::from_le_bytes(get(packet.buffer_mut(), TRANSFER_LENGTH_OFFSET)),
        0
    );
    assert!(matches!(
        PassThroughPacket::new(AccessMode::ReadOnly, &map),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied
    ));
}

#[test]
fn reserved_discovery_rejects_nonidentity_and_near_match_commands() {
    const FIRMWARE_PREFIX: &[u8] = &[0x3c, 2, 0xf1, 0, 0, 0, 0, 0, 48, 0];
    const MAP: &[u8] = &[0x3b, 2, 0x41, 0xa5, 0xaa, 0xaa, 0, 0, 0, 0];
    for cmd in [
        request(FIRMWARE_PREFIX, DataTransfer::Read(47)),
        request(FIRMWARE_PREFIX, DataTransfer::Write(&[0; 48])),
        request(
            &[0x3c, 2, 0xf1, 0, 0, 0, 0, 0, 49, 0],
            DataTransfer::Read(49),
        ),
        request(
            &[0x3c, 2, 0xb0, 0, 0, 5, 0, 0, 164, 0],
            DataTransfer::Read(164),
        ),
        request(
            &[0x3c, 2, 0xb0, 0x51, 0, 0, 0, 0, 164, 0],
            DataTransfer::Read(164),
        ),
        request(MAP, DataTransfer::Read(0)),
        request(MAP, DataTransfer::Write(&[0])),
        request(
            &[0x3b, 2, 0x41, 0xa5, 0xaa, 0xab, 0, 0, 0, 0],
            DataTransfer::Write(&[]),
        ),
        request(
            &[0x3c, 2, 0x93, 0x3c, 0x4e, 0x0c, 0, 0, 4, 0],
            DataTransfer::Read(4),
        ),
        request(
            &[0x4c, 0, 0, 0, 0, 0, 0, 5, 0, 0],
            DataTransfer::Write(&[0; 1280]),
        ),
        request(READ_BUFFER, DataTransfer::Read(64)),
    ] {
        assert!(matches!(
            PassThroughPacket::new(AccessMode::Discovery, &cmd),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied
        ));
    }
}

#[test]
fn pass_through_encodes_the_windows_abi_and_rounds_up_timeout() {
    let mut cmd = request(INQUIRY, DataTransfer::Read(96));
    cmd.timeout = Duration::from_millis(1001);
    let mut packet = PassThroughPacket::new(AccessMode::ReadOnly, &cmd).unwrap();
    let bytes = packet.buffer_mut();
    assert_eq!(&bytes[2..12], &[0, 0, 0, 0, 6, 64, 1, 0, 0, 0]);
    assert_eq!(&bytes[12..20], &[96, 0, 0, 0, 2, 0, 0, 0]);
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(&bytes[..2], &[56, 0]);
        assert_eq!(&bytes[24..36], &[0, 16, 0, 0, 0, 0, 0, 0, 56, 0, 0, 0]);
        assert_eq!(&bytes[36..42], INQUIRY);
    }
    #[cfg(target_pointer_width = "32")]
    {
        assert_eq!(&bytes[..2], &[44, 0]);
        assert_eq!(&bytes[20..28], &[0, 16, 0, 0, 44, 0, 0, 0]);
        assert_eq!(&bytes[28..34], INQUIRY);
    }
    assert_eq!(bytes.len(), 4096 + 96);
}

#[test]
fn rejects_empty_or_oversize_cdb_and_out_of_range_transfer_and_timeout() {
    let overflow = vec![0; 16 * 1024 + 1];
    for cmd in [
        request(&[], DataTransfer::Read(1)),
        request(&[0; 17], DataTransfer::Read(1)),
        request(&[0x88; 16], DataTransfer::Read(16 * 1024 + 1)),
        request(&[0x3b; 10], DataTransfer::Write(&overflow)),
        ScsiRequest {
            timeout: Duration::ZERO,
            ..request(INQUIRY, DataTransfer::Read(96))
        },
        ScsiRequest {
            timeout: Duration::from_millis(120_001),
            ..request(INQUIRY, DataTransfer::Read(96))
        },
    ] {
        assert!(matches!(
            PassThroughPacket::new(AccessMode::ReadWrite, &cmd),
            Err(error) if error.kind() == io::ErrorKind::InvalidInput
        ));
    }
    let cmd = ScsiRequest {
        timeout: Duration::from_secs(120),
        ..request(&[0x88; 16], DataTransfer::Read(16 * 1024))
    };
    assert_eq!(
        PassThroughPacket::new(AccessMode::ReadWrite, &cmd)
            .unwrap()
            .buffer_mut()
            .len(),
        4096 + 16 * 1024
    );
}

#[test]
fn preserves_check_condition_and_sense_without_assuming_data_arrived() {
    let cmd = request(READ_BUFFER, DataTransfer::Read(64));
    let mut packet = PassThroughPacket::new(AccessMode::ReadWrite, &cmd).unwrap();
    let sense = [0x72, 0x05, 0x24, 0, 0, 0, 0, 0];
    let buffer = packet.buffer_mut();
    buffer[STATUS_OFFSET] = 0x02;
    buffer[SENSE_LENGTH_OFFSET] = 8;
    put(buffer, TRANSFER_LENGTH_OFFSET, 0_u32.to_le_bytes());
    put(buffer, HEADER_SIZE, sense);

    let completed = packet.decode(HEADER_SIZE + 8).unwrap();
    assert_eq!(completed.scsi_status, 0x02);
    assert_eq!(completed.sense, sense);
    assert_eq!(completed.transferred, 0);
    assert_eq!(completed.residual, 64);
    assert_eq!(completed.data, [] as [u8; 0]);
}

#[test]
fn preserves_short_read_and_rejects_full_count_with_short_output_buffer() {
    let cmd = request(INQUIRY, DataTransfer::Read(96));
    let mut packet = PassThroughPacket::new(AccessMode::ReadOnly, &cmd).unwrap();
    let buffer = packet.buffer_mut();
    buffer[SENSE_LENGTH_OFFSET] = 0;
    put(buffer, DATA_OFFSET, [1, 2, 3]);

    assert!(matches!(
        packet.decode(DATA_OFFSET + 3),
        Err(error) if error.kind() == io::ErrorKind::InvalidData
    ));

    put(
        packet.buffer_mut(),
        TRANSFER_LENGTH_OFFSET,
        3_u32.to_le_bytes(),
    );
    let completed = packet.decode(DATA_OFFSET + 3).unwrap();
    assert_eq!(completed.data, [1, 2, 3]);
    assert_eq!(completed.transferred, 3);
    assert_eq!(completed.residual, 93);
}

#[test]
fn data_out_count_comes_from_returned_header_without_echoing_input() {
    let cmd = request(
        &[0x3b, 6, 0, 0, 0, 0, 0, 0, 4, 0],
        DataTransfer::Write(&[1, 2, 3, 4]),
    );
    let mut packet = PassThroughPacket::new(AccessMode::ReadWrite, &cmd).unwrap();
    let buffer = packet.buffer_mut();
    assert_eq!(&buffer[4096..4100], &[1, 2, 3, 4]);
    buffer[SENSE_LENGTH_OFFSET] = 0;
    put(buffer, TRANSFER_LENGTH_OFFSET, 2_u32.to_le_bytes());
    let completed = packet.decode(HEADER_SIZE).unwrap();
    assert_eq!(completed.transferred, 2);
    assert_eq!(completed.residual, 2);
    assert_eq!(completed.data, [] as [u8; 0]);
}

#[test]
fn rejects_malformed_return_counts_offsets_and_sense() {
    let cmd = request(INQUIRY, DataTransfer::Read(96));
    let mut packet = PassThroughPacket::new(AccessMode::ReadOnly, &cmd).unwrap();
    put(
        packet.buffer_mut(),
        TRANSFER_LENGTH_OFFSET,
        0_u32.to_le_bytes(),
    );
    for invalid_count in [HEADER_SIZE - 1, DATA_OFFSET + 97] {
        assert!(matches!(
            packet.decode(invalid_count),
            Err(error) if error.kind() == io::ErrorKind::InvalidData
        ));
    }

    for (offset, value, returned) in [
        (0, 0, DATA_OFFSET + 96),
        (CDB_LENGTH_OFFSET, 17, DATA_OFFSET + 96),
        (DIRECTION_OFFSET, 2, DATA_OFFSET + 96),
        (DATA_FIELD_OFFSET, 1, DATA_OFFSET + 96),
        (SENSE_FIELD_OFFSET, 0, DATA_OFFSET + 96),
        (SENSE_LENGTH_OFFSET, 65, DATA_OFFSET + 96),
        (SENSE_LENGTH_OFFSET, 32, HEADER_SIZE + 31),
        (TRANSFER_LENGTH_OFFSET, 97, DATA_OFFSET + 96),
    ] {
        let prior = packet.buffer_mut()[offset];
        packet.buffer_mut()[offset] = value;
        assert!(matches!(
            packet.decode(returned),
            Err(error) if error.kind() == io::ErrorKind::InvalidData
        ));
        packet.buffer_mut()[offset] = prior;
    }
}
