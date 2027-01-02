//! Direct UDF 1.02+ reader adapter for DVD-Audio `AUDIO_TS/` volumes without OS mounting.

use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::descriptors::SECTOR_SIZE;
use crate::error::UdfError;
use crate::volume::{SectorReader, UdfDirEntry, UdfVolume};

/// Default chunk size (64 sectors = 128 KiB) when streaming `.AOB` sectors.
pub const DEFAULT_AOB_CHUNK_SECTORS: u32 = 64;

/// Thread-safe DVD-Audio `AUDIO_TS/` reader backed by a read-only [`UdfVolume`].
///
/// Mirrors [`crate::UdfBdmvSource`] for UDF 1.02 DVD-Audio discs and ISO images,
/// probing and reading `AUDIO_TS.IFO`, `DVDAUDIO.MKB`, `ATS_01_0.IFO`..`ATS_09_0.IFO`,
/// and `ATS_01_1.AOB`..`ATS_09_9.AOB` without requiring OS mounting.
#[derive(Debug)]
pub struct UdfDvdaSource<R: SectorReader> {
    volume: Mutex<UdfVolume<R>>,
}

impl<R: SectorReader> UdfDvdaSource<R> {
    /// Wraps an already-opened [`UdfVolume`].
    #[must_use]
    pub const fn new(volume: UdfVolume<R>) -> Self {
        Self {
            volume: Mutex::new(volume),
        }
    }

    /// Opens a UDF volume from `reader` and wraps it as a [`UdfDvdaSource`].
    pub fn open(reader: R) -> Result<Self, UdfError> {
        Ok(Self::new(UdfVolume::open(reader)?))
    }

    /// Returns a mutable reference to the underlying [`UdfVolume`].
    pub fn volume_mut(&mut self) -> &mut UdfVolume<R> {
        self.volume
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Consumes this source and returns the underlying [`UdfVolume`].
    #[must_use]
    pub fn into_volume(self) -> UdfVolume<R> {
        self.volume
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the volume label of the underlying UDF volume.
    #[must_use]
    pub fn volume_label(&self) -> String {
        self.lock_volume().volume_label().to_owned()
    }

    /// Returns `true` when the volume contains a DVD-Audio `AUDIO_TS/AUDIO_TS.IFO`
    /// (or root-level `AUDIO_TS.IFO`) regular file.
    #[must_use]
    pub fn has_audio_ts(&self) -> bool {
        let mut vol = self.lock_volume();
        for path in ["AUDIO_TS/AUDIO_TS.IFO", "AUDIO_TS.IFO"] {
            if let Ok(meta) = vol.stat(path) {
                if !meta.is_dir && meta.size > 0 {
                    return true;
                }
            }
        }
        false
    }

    /// Lists all regular files inside `AUDIO_TS/` (or volume root if `AUDIO_TS/` is absent)
    /// along with their UDF byte sizes, sorted deterministically by uppercase name.
    pub fn list_audio_ts_files(&self) -> Result<Vec<(String, u64)>, UdfError> {
        let mut vol = self.lock_volume();
        let entries = list_audio_ts_entries(&mut vol)?;
        let mut files = Vec::new();
        for entry in entries {
            if entry.is_dir {
                continue;
            }
            let meta = vol.stat_icb(entry.icb.location)?;
            files.push((entry.name, meta.size));
        }
        files.sort_by(|a, b| {
            a.0.to_ascii_uppercase()
                .cmp(&b.0.to_ascii_uppercase())
                .then_with(|| a.0.cmp(&b.0))
        });
        Ok(files)
    }

    /// Reads a required file from `AUDIO_TS/<filename>` (falling back to `<filename>` at root).
    pub fn read_audio_ts_file(&self, filename: &str) -> Result<Vec<u8>, UdfError> {
        let trimmed = filename.trim_start_matches(['/', '\\']);
        let primary = format!("AUDIO_TS/{trimmed}");
        let mut vol = self.lock_volume();
        match vol.read_file(&primary) {
            Ok(bytes) => Ok(bytes),
            Err(UdfError::FileNotFound(_)) => vol.read_file(trimmed),
            Err(err) => Err(err),
        }
    }

    /// Reads an optional file from `AUDIO_TS/<filename>` (or root), returning `Ok(None)` when absent.
    pub fn read_optional_audio_ts_file(&self, filename: &str) -> Result<Option<Vec<u8>>, UdfError> {
        match self.read_audio_ts_file(filename) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(UdfError::FileNotFound(_) | UdfError::NotADirectory(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Reads `AUDIO_TS.IFO`, falling back to `AUDIO_TS.BUP` if `AUDIO_TS.IFO` is absent.
    pub fn read_audio_ts_ifo(&self) -> Result<Vec<u8>, UdfError> {
        match self.read_audio_ts_file("AUDIO_TS.IFO") {
            Ok(bytes) => Ok(bytes),
            Err(UdfError::FileNotFound(_)) => self.read_audio_ts_file("AUDIO_TS.BUP"),
            Err(err) => Err(err),
        }
    }

    /// Reads optional `DVDAUDIO.MKB` from `AUDIO_TS/` (or disc root).
    pub fn read_dvdaudio_mkb(&self) -> Result<Option<Vec<u8>>, UdfError> {
        self.read_optional_audio_ts_file("DVDAUDIO.MKB")
    }

    /// Reads `ATS_xx_0.IFO` (`ats_num` in `1..=9`), falling back to `ATS_xx_0.BUP` when absent.
    pub fn read_ats_ifo(&self, ats_num: u8) -> Result<Vec<u8>, UdfError> {
        if !(1..=9).contains(&ats_num) {
            return Err(UdfError::FileNotFound(format!(
                "ATS_{ats_num:02}_0.IFO (out of range 1..=9)"
            )));
        }
        let ifo_name = format!("ATS_{ats_num:02}_0.IFO");
        match self.read_audio_ts_file(&ifo_name) {
            Ok(bytes) => Ok(bytes),
            Err(UdfError::FileNotFound(_)) => {
                let bup_name = format!("ATS_{ats_num:02}_0.BUP");
                self.read_audio_ts_file(&bup_name)
            }
            Err(err) => Err(err),
        }
    }

    /// Lists all `ATS_xx_1.AOB`..`ATS_xx_9.AOB` files belonging to Audio Title Set `ats_num`
    /// (`1..=9`) in ascending part order, returning `(filename, size_bytes)`.
    pub fn list_ats_aobs(&self, ats_num: u8) -> Result<Vec<(String, u64)>, UdfError> {
        if !(1..=9).contains(&ats_num) {
            return Ok(Vec::new());
        }
        let prefix = format!("ATS_{ats_num:02}_");
        let files = self.list_audio_ts_files()?;
        let mut parts: Vec<(u8, String, u64)> = Vec::new();
        for (name, size) in files {
            let upper = name.to_ascii_uppercase();
            if upper.len() == 12
                && upper.starts_with(&prefix)
                && std::path::Path::new(&upper)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("AOB"))
            {
                let digit = upper.as_bytes()[7];
                if (b'1'..=b'9').contains(&digit) {
                    parts.push((digit - b'0', name, size));
                }
            }
        }
        parts.sort_by_key(|(part, _, _)| *part);
        Ok(parts
            .into_iter()
            .map(|(_, name, size)| (name, size))
            .collect())
    }

    /// Reads byte range `[offset, offset + len)` from `AUDIO_TS/<filename>` (or root).
    pub fn read_aob_range(
        &self,
        filename: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, UdfError> {
        let trimmed = filename.trim_start_matches(['/', '\\']);
        let primary = format!("AUDIO_TS/{trimmed}");
        let mut vol = self.lock_volume();
        match vol.read_file_range(&primary, offset, len) {
            Ok(bytes) => Ok(bytes),
            Err(UdfError::FileNotFound(_)) => vol.read_file_range(trimmed, offset, len),
            Err(err) => Err(err),
        }
    }

    /// Streams `sector_count` contiguous 2048-byte sectors starting at `start_sector`
    /// from `AUDIO_TS/<filename>` in chunks of up to `chunk_sectors`.
    pub fn stream_aob_sectors(
        &self,
        filename: &str,
        start_sector: u32,
        sector_count: u32,
        chunk_sectors: u32,
        on_chunk: &mut dyn FnMut(&[u8]) -> Result<(), UdfError>,
    ) -> Result<(), UdfError> {
        if sector_count == 0 {
            return Ok(());
        }
        let step_sectors = chunk_sectors.max(1);
        let mut remaining = sector_count;
        let mut cur_sector = u64::from(start_sector);
        while remaining > 0 {
            let take = remaining.min(step_sectors);
            let offset = cur_sector.saturating_mul(SECTOR_SIZE as u64);
            let byte_len = take as usize * SECTOR_SIZE;
            let data = self.read_aob_range(filename, offset, byte_len)?;
            if data.is_empty() {
                break;
            }
            on_chunk(&data)?;
            let got_sectors = (data.len() / SECTOR_SIZE) as u32;
            if got_sectors == 0 {
                break;
            }
            cur_sector = cur_sector.saturating_add(u64::from(got_sectors));
            remaining = remaining.saturating_sub(got_sectors);
            if data.len() < byte_len {
                break;
            }
        }
        Ok(())
    }

    fn lock_volume(&self) -> MutexGuard<'_, UdfVolume<R>> {
        self.volume.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn list_audio_ts_entries<R: SectorReader>(
    vol: &mut UdfVolume<R>,
) -> Result<Vec<UdfDirEntry>, UdfError> {
    match vol.list_dir("AUDIO_TS") {
        Ok(entries) => Ok(entries),
        Err(UdfError::FileNotFound(_)) => vol.list_dir("/"),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::descriptors::{
        descriptor_tag_checksum, udf_crc16, AVDP_PRIMARY_LBA, FID_CHAR_DIRECTORY, FID_CHAR_PARENT,
        ICB_FT_DIRECTORY, ICB_FT_FILE, TAG_AVDP, TAG_FE, TAG_FID, TAG_FSD, TAG_LVD, TAG_PD,
        TAG_PVD, TAG_TD,
    };
    use crate::volume::SliceSectorReader;

    fn write_tag(buf: &mut [u8], tag_id: u16, tag_location: u32, crc_len: u16) {
        buf[0..2].copy_from_slice(&tag_id.to_le_bytes());
        buf[2..4].copy_from_slice(&2u16.to_le_bytes()); // UDF 1.02 descriptor version 2
        buf[5] = 0;
        buf[6..8].copy_from_slice(&1u16.to_le_bytes());
        buf[10..12].copy_from_slice(&crc_len.to_le_bytes());
        buf[12..16].copy_from_slice(&tag_location.to_le_bytes());
        let crc = udf_crc16(&buf[16..16 + usize::from(crc_len)]);
        buf[8..10].copy_from_slice(&crc.to_le_bytes());
        let mut hdr = [0u8; 16];
        hdr.copy_from_slice(&buf[0..16]);
        buf[4] = descriptor_tag_checksum(&hdr);
    }

    fn write_dstring(dst: &mut [u8], text: &str) {
        dst.fill(0);
        if text.is_empty() {
            return;
        }
        let max_chars = dst.len().saturating_sub(2);
        let bytes = &text.as_bytes()[..text.len().min(max_chars)];
        dst[0] = 8; // OSTA CS0 8-bit
        dst[1..=bytes.len()].copy_from_slice(bytes);
        dst[dst.len() - 1] = (1 + bytes.len()) as u8;
    }

    fn encode_fid(name: &str, characteristics: u8, icb_block: u32, tag_location: u32) -> Vec<u8> {
        let mut name_bytes = Vec::new();
        if !name.is_empty() {
            name_bytes.push(8u8); // CS0 8-bit
            name_bytes.extend_from_slice(name.as_bytes());
        }
        let raw_len = 38 + name_bytes.len();
        let pad = (4 - (raw_len % 4)) % 4;
        let mut buf = vec![0u8; raw_len + pad];
        buf[16..18].copy_from_slice(&1u16.to_le_bytes()); // file version number
        buf[18] = characteristics;
        buf[19] = name_bytes.len() as u8;
        // ICB LongAd: len=2048, block=icb_block, part=0
        buf[20..24].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
        buf[24..28].copy_from_slice(&icb_block.to_le_bytes());
        buf[28..30].copy_from_slice(&0u16.to_le_bytes());
        // L_IU = 0
        buf[36..38].copy_from_slice(&0u16.to_le_bytes());
        buf[38..38 + name_bytes.len()].copy_from_slice(&name_bytes);
        let crc_len = (buf.len() - 16) as u16;
        write_tag(&mut buf, TAG_FID, tag_location, crc_len);
        buf
    }

    fn encode_fe_short_ad(
        tag_location: u32,
        file_type: u8,
        info_len: u64,
        extent_len: u32,
        extent_block: u32,
        unique_id: u64,
    ) -> [u8; SECTOR_SIZE] {
        let mut sec = [0u8; SECTOR_SIZE];
        // ICB Tag (bytes 16..36)
        sec[27] = file_type;
        // flags = 0 (ShortAd)
        sec[34..36].copy_from_slice(&0u16.to_le_bytes());
        // Information Length (bytes 56..64)
        sec[56..64].copy_from_slice(&info_len.to_le_bytes());
        // Unique ID (bytes 144..152)
        sec[144..152].copy_from_slice(&unique_id.to_le_bytes());
        // L_EA = 0 (bytes 168..172), L_AD = 8 (bytes 172..176)
        let l_ad = if extent_len > 0 { 8u32 } else { 0u32 };
        sec[172..176].copy_from_slice(&l_ad.to_le_bytes());
        if extent_len > 0 {
            sec[176..180].copy_from_slice(&extent_len.to_le_bytes());
            sec[180..184].copy_from_slice(&extent_block.to_le_bytes());
        }
        write_tag(
            &mut sec,
            TAG_FE,
            tag_location,
            (176 + l_ad as usize - 16) as u16,
        );
        sec
    }

    /// Builds a minimal UDF 1.02 image (Type 1 Physical Partition + `TAG_FE` File Entries)
    /// containing an `AUDIO_TS/` directory with the supplied files.
    fn build_udf102_dvda_image(volume_label: &str, files: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
        const PART_START: u32 = 260;
        // Layout inside partition 0 (blocks relative to PART_START):
        //   0: FSD
        //   1: Root dir FE
        //   2: Root dir FID stream (parent + AUDIO_TS)
        //   3: AUDIO_TS dir FE
        //   4: AUDIO_TS dir FID stream
        //   5..: per-file FE + data blocks
        let mut next_block = 5u32;
        let mut part_blocks: Vec<[u8; SECTOR_SIZE]> = vec![[0u8; SECTOR_SIZE]; 5];
        let mut audio_fids = encode_fid("", FID_CHAR_DIRECTORY | FID_CHAR_PARENT, 1, 4);

        for (idx, (name, data)) in files.iter().enumerate() {
            let fe_block = next_block;
            next_block += 1;
            part_blocks.push([0u8; SECTOR_SIZE]);

            let data_block = next_block;
            let data_sectors = data.len().div_ceil(SECTOR_SIZE);
            for s in 0..data_sectors {
                let mut sec = [0u8; SECTOR_SIZE];
                let start = s * SECTOR_SIZE;
                let end = (start + SECTOR_SIZE).min(data.len());
                sec[..end - start].copy_from_slice(&data[start..end]);
                part_blocks.push(sec);
                next_block += 1;
            }

            part_blocks[fe_block as usize] = encode_fe_short_ad(
                fe_block,
                ICB_FT_FILE,
                data.len() as u64,
                data.len() as u32,
                data_block,
                (16 + idx) as u64,
            );
            audio_fids.extend_from_slice(&encode_fid(name, 0, fe_block, 4));
        }

        assert!(audio_fids.len() <= SECTOR_SIZE);
        part_blocks[4][..audio_fids.len()].copy_from_slice(&audio_fids);
        part_blocks[3] = encode_fe_short_ad(
            3,
            ICB_FT_DIRECTORY,
            audio_fids.len() as u64,
            audio_fids.len() as u32,
            4,
            2,
        );

        let mut root_fids = encode_fid("", FID_CHAR_DIRECTORY | FID_CHAR_PARENT, 1, 2);
        root_fids.extend_from_slice(&encode_fid("AUDIO_TS", FID_CHAR_DIRECTORY, 3, 2));
        part_blocks[2][..root_fids.len()].copy_from_slice(&root_fids);
        part_blocks[1] = encode_fe_short_ad(
            1,
            ICB_FT_DIRECTORY,
            root_fids.len() as u64,
            root_fids.len() as u32,
            2,
            1,
        );

        // Block 0: File Set Descriptor (Tag 256)
        let mut fsd = [0u8; SECTOR_SIZE];
        fsd[400..404].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
        fsd[404..408].copy_from_slice(&1u32.to_le_bytes()); // root ICB block 1
        fsd[408..410].copy_from_slice(&0u16.to_le_bytes()); // partition 0
        write_tag(&mut fsd, TAG_FSD, 0, 512 - 16);
        part_blocks[0] = fsd;

        let part_len = part_blocks.len() as u32;
        let total_sectors = (PART_START + part_len + 4) as usize;
        let mut img = vec![0u8; total_sectors * SECTOR_SIZE];

        let put_sector = |img: &mut [u8], lba: u32, sec: &[u8; SECTOR_SIZE]| {
            let off = lba as usize * SECTOR_SIZE;
            img[off..off + SECTOR_SIZE].copy_from_slice(sec);
        };

        // Main VDS at LBA 32..36
        let mut pvd = [0u8; SECTOR_SIZE];
        write_dstring(&mut pvd[24..56], volume_label);
        write_tag(&mut pvd, TAG_PVD, 32, 512 - 16);
        put_sector(&mut img, 32, &pvd);

        let mut pd = [0u8; SECTOR_SIZE];
        pd[22..24].copy_from_slice(&0u16.to_le_bytes()); // partition number 0
        pd[188..192].copy_from_slice(&PART_START.to_le_bytes());
        pd[192..196].copy_from_slice(&part_len.to_le_bytes());
        write_tag(&mut pd, TAG_PD, 33, 512 - 16);
        put_sector(&mut img, 33, &pd);

        let mut lvd = [0u8; SECTOR_SIZE];
        write_dstring(&mut lvd[84..212], volume_label);
        lvd[212..216].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
        // FSD LongAd at 248..264: len=2048, block=0, part=0
        lvd[248..252].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
        lvd[252..256].copy_from_slice(&0u32.to_le_bytes());
        lvd[256..258].copy_from_slice(&0u16.to_le_bytes());
        // Map table length = 6 (one Type 1 Physical Partition Map), num maps = 1
        lvd[264..268].copy_from_slice(&6u32.to_le_bytes());
        lvd[268..272].copy_from_slice(&1u32.to_le_bytes());
        // Type 1 map at 440..446
        lvd[440] = 1;
        lvd[441] = 6;
        lvd[442..444].copy_from_slice(&1u16.to_le_bytes());
        lvd[444..446].copy_from_slice(&0u16.to_le_bytes());
        write_tag(&mut lvd, TAG_LVD, 34, 446 - 16);
        put_sector(&mut img, 34, &lvd);

        let mut td = [0u8; SECTOR_SIZE];
        write_tag(&mut td, TAG_TD, 35, 512 - 16);
        put_sector(&mut img, 35, &td);

        // AVDP at LBA 256
        let mut avdp = [0u8; SECTOR_SIZE];
        avdp[16..20].copy_from_slice(&(4 * SECTOR_SIZE as u32).to_le_bytes());
        avdp[20..24].copy_from_slice(&32u32.to_le_bytes());
        avdp[24..28].copy_from_slice(&(4 * SECTOR_SIZE as u32).to_le_bytes());
        avdp[28..32].copy_from_slice(&32u32.to_le_bytes());
        write_tag(&mut avdp, TAG_AVDP, AVDP_PRIMARY_LBA as u32, 512 - 16);
        put_sector(&mut img, AVDP_PRIMARY_LBA as u32, &avdp);

        for (i, sec) in part_blocks.iter().enumerate() {
            put_sector(&mut img, PART_START + i as u32, sec);
        }
        img
    }

    #[test]
    fn udf102_dvda_source_probes_and_reads_audio_ts_files_and_aob_sectors() {
        // Regression: verifies UdfDvdaSource opens a pure UDF 1.02 (Type 1 Physical Partition,
        // TAG_FE) image with no Metadata Partition, reads AUDIO_TS.IFO, optional DVDAUDIO.MKB,
        // ATS_01_0.IFO, lists ATS_01_*.AOB in part order, and streams exact AOB sector ranges.
        let mut files = BTreeMap::new();
        let mut amg = vec![0u8; SECTOR_SIZE];
        amg[0..12].copy_from_slice(b"DVDAUDIO-AMG");
        let mut ats = vec![0u8; SECTOR_SIZE];
        ats[0..12].copy_from_slice(b"DVDAUDIO-ATS");
        let mkb = vec![0x01, 0x02, 0x03, 0x04];
        let mut aob1 = vec![0u8; 3 * SECTOR_SIZE];
        aob1[0..4].copy_from_slice(&[0x00, 0x00, 0x01, 0xBA]);
        aob1[SECTOR_SIZE..SECTOR_SIZE + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        aob1[2 * SECTOR_SIZE..2 * SECTOR_SIZE + 4].copy_from_slice(&[0x55, 0x66, 0x77, 0x88]);
        let aob2 = vec![0xAB; SECTOR_SIZE];

        files.insert("AUDIO_TS.IFO".to_owned(), amg.clone());
        files.insert("DVDAUDIO.MKB".to_owned(), mkb.clone());
        files.insert("ATS_01_0.IFO".to_owned(), ats.clone());
        files.insert("ATS_01_2.AOB".to_owned(), aob2.clone());
        files.insert("ATS_01_1.AOB".to_owned(), aob1.clone());

        let image = build_udf102_dvda_image("DVDA_TEST", &files);
        let source = UdfDvdaSource::open(SliceSectorReader::new(&image)).unwrap();
        assert!(source.has_audio_ts());
        assert_eq!(source.volume_label(), "DVDA_TEST");
        assert_eq!(source.read_audio_ts_ifo().unwrap(), amg);
        assert_eq!(source.read_dvdaudio_mkb().unwrap(), Some(mkb));
        assert_eq!(source.read_ats_ifo(1).unwrap(), ats);
        assert!(source.read_ats_ifo(2).is_err());

        let listed_aobs = source.list_ats_aobs(1).unwrap();
        assert_eq!(
            listed_aobs,
            vec![
                ("ATS_01_1.AOB".to_owned(), (3 * SECTOR_SIZE) as u64),
                ("ATS_01_2.AOB".to_owned(), SECTOR_SIZE as u64),
            ]
        );

        let mut streamed = Vec::new();
        source
            .stream_aob_sectors("ATS_01_1.AOB", 1, 2, 1, &mut |chunk| {
                streamed.extend_from_slice(chunk);
                Ok(())
            })
            .unwrap();
        assert_eq!(streamed, aob1[SECTOR_SIZE..3 * SECTOR_SIZE]);
    }
}
