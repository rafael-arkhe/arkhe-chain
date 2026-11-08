use arkhe_os_core::error::ArkheError;

const SECTOR: usize = 2048;

pub struct IsoBuilder;

impl IsoBuilder {
    /// Writes a minimal ISO 9660 volume. It is not a bootable Arkhe image.
    pub fn build() -> Result<Vec<u8>, ArkheError> {
        const ROOT_SECTOR: u32 = 18;
        const L_PATH_SECTOR: u32 = 19;
        const M_PATH_SECTOR: u32 = 20;
        const SECTOR_COUNT: u32 = 21;
        const DIR_SIZE: u32 = 68;

        let mut image = vec![0u8; SECTOR_COUNT as usize * SECTOR];
        write_pvd(
            &mut image[16 * SECTOR..(17 * SECTOR)],
            SECTOR_COUNT,
            ROOT_SECTOR,
            DIR_SIZE,
            L_PATH_SECTOR,
            M_PATH_SECTOR,
        );
        write_terminator(&mut image[17 * SECTOR..(18 * SECTOR)]);
        write_directory(
            &mut image[ROOT_SECTOR as usize * SECTOR..(ROOT_SECTOR as usize + 1) * SECTOR],
            ROOT_SECTOR,
            DIR_SIZE,
        );
        write_path_table(
            &mut image[L_PATH_SECTOR as usize * SECTOR..(L_PATH_SECTOR as usize + 1) * SECTOR],
            ROOT_SECTOR,
            false,
        );
        write_path_table(
            &mut image[M_PATH_SECTOR as usize * SECTOR..(M_PATH_SECTOR as usize + 1) * SECTOR],
            ROOT_SECTOR,
            true,
        );
        Ok(image)
    }
}

fn write_pvd(
    sector: &mut [u8],
    volume_sectors: u32,
    root_sector: u32,
    dir_size: u32,
    l_path: u32,
    m_path: u32,
) {
    sector[0] = 1;
    sector[1..6].copy_from_slice(b"CD001");
    sector[6] = 1;
    write_astr(&mut sector[8..40], "ARKHE OS");
    write_astr(&mut sector[40..72], "ARKHE");
    both32(&mut sector[80..88], volume_sectors);
    both16(&mut sector[120..124], 1);
    both16(&mut sector[124..128], 1);
    both16(&mut sector[128..132], SECTOR as u16);
    sector[132..136].copy_from_slice(&10u32.to_le_bytes());
    sector[136..140].copy_from_slice(&10u32.to_be_bytes());
    sector[140..144].copy_from_slice(&l_path.to_le_bytes());
    sector[148..152].copy_from_slice(&m_path.to_be_bytes());
    write_dir_record(&mut sector[156..190], root_sector, dir_size, 0x00);
}

fn write_terminator(sector: &mut [u8]) {
    sector[0] = 0xFF;
    sector[1..6].copy_from_slice(b"CD001");
    sector[6] = 1;
}

fn write_directory(sector: &mut [u8], extent: u32, size: u32) {
    write_dir_record(&mut sector[0..34], extent, size, 0x00);
    write_dir_record(&mut sector[34..68], extent, size, 0x01);
}

fn write_dir_record(out: &mut [u8], extent: u32, size: u32, name: u8) {
    out[0] = 34;
    both32(&mut out[2..10], extent);
    both32(&mut out[10..18], size);
    out[18] = 126;
    out[19] = 11;
    out[20] = 8;
    out[25] = 0x02;
    both16(&mut out[28..32], 1);
    out[32] = 1;
    out[33] = name;
}

fn write_path_table(sector: &mut [u8], extent: u32, big: bool) {
    sector[0] = 1;
    if big {
        sector[2..6].copy_from_slice(&extent.to_be_bytes());
        sector[6..8].copy_from_slice(&1u16.to_be_bytes());
    } else {
        sector[2..6].copy_from_slice(&extent.to_le_bytes());
        sector[6..8].copy_from_slice(&1u16.to_le_bytes());
    }
}

fn write_astr(out: &mut [u8], text: &str) {
    out.fill(b' ');
    let bytes = text.as_bytes();
    out[..bytes.len()].copy_from_slice(bytes);
}

fn both16(out: &mut [u8], value: u16) {
    out[..2].copy_from_slice(&value.to_le_bytes());
    out[2..4].copy_from_slice(&value.to_be_bytes());
}

fn both32(out: &mut [u8], value: u32) {
    out[..4].copy_from_slice(&value.to_le_bytes());
    out[4..8].copy_from_slice(&value.to_be_bytes());
}
