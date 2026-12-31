//! Reed-Solomon FEC decoder (port of src/rs_fec.c).
//! GF(256) with modulus 0x1d; k=100/m=5 uses the reverse-engineered G matrix.

pub const RS_MODULUS: u16 = 0x1d;
pub const RS_SIZE: usize = 0xFF;
pub const RS_FEC_MAX_DATA: usize = 255;

// Hardcoded G matrix for k=100, m=5
const FEC_G0_K100: [u8; 100] = [
    0x20, 0x85, 0x89, 0xdf, 0xd0, 0x65, 0xb2, 0xf4, 0x44, 0x56, 0x3f, 0x25, 0x73, 0x51, 0x48, 0x62, 0x75,
    0x74, 0x91, 0x7d, 0xfa, 0xaf, 0x25, 0x9d, 0xdf, 0x9b, 0x94, 0xc7, 0x53, 0x65, 0xa0, 0x81, 0xde, 0x07,
    0xf8, 0x3f, 0x09, 0x94, 0xdf, 0x5c, 0x7d, 0x3e, 0x24, 0xc5, 0xd4, 0x7c, 0xf4, 0xfe, 0x71, 0x7f, 0x2d,
    0x46, 0x43, 0x0e, 0x10, 0x38, 0xe6, 0xeb, 0x45, 0x90, 0x25, 0xc2, 0x08, 0x37, 0xe0, 0x9e, 0xb7, 0x84,
    0x55, 0x98, 0x50, 0xd0, 0xf1, 0x15, 0x30, 0xdf, 0xa2, 0x7c, 0x3b, 0xee, 0x6b, 0xaa, 0xc8, 0x20, 0xce,
    0xf9, 0x38, 0x26, 0xb7, 0x80, 0x76, 0x2f, 0xa5, 0xeb, 0x33, 0x13, 0x1b, 0x1c, 0x12, 0x14,
];

const FEC_G4_K100: [u8; 100] = [
    0x3c, 0x66, 0xa8, 0x11, 0xcc, 0xfa, 0x41, 0x6f, 0x0a, 0x26, 0x39, 0xf6, 0xa0, 0xab, 0x97, 0x84, 0x82,
    0x69, 0xd4, 0x43, 0xb9, 0xdc, 0x1d, 0xfe, 0xb0, 0xe2, 0x4e, 0x60, 0x08, 0x83, 0x29, 0x24, 0xdb, 0xd8,
    0xce, 0x12, 0x8d, 0x99, 0x4b, 0x3c, 0x8b, 0x14, 0x0d, 0x4d, 0xa4, 0x60, 0xe0, 0x47, 0xeb, 0xe8, 0x70,
    0x17, 0x20, 0xfd, 0x61, 0x65, 0x45, 0xc2, 0xcc, 0x2f, 0xc7, 0xce, 0xb5, 0x65, 0x0d, 0x74, 0x26, 0x32,
    0x39, 0x76, 0x3a, 0x5e, 0x21, 0x20, 0xb5, 0xd9, 0x75, 0x59, 0xf5, 0xf2, 0x3d, 0xb4, 0x91, 0x50, 0x23,
    0xaa, 0x74, 0xf2, 0xae, 0x94, 0x03, 0x71, 0xcd, 0xf0, 0x97, 0xa5, 0xf5, 0xe8, 0xc4, 0xd8,
];

fn get_g_coefficient(row: usize, col: usize) -> u8 {
    if row < 4 {
        let grp = col / 4;
        let pos = col % 4;
        let mapped_col = grp * 4 + (pos ^ row);
        FEC_G0_K100[mapped_col]
    } else if row == 4 {
        FEC_G4_K100[col]
    } else {
        0
    }
}

// GF tables (initialized lazily on first use)
static TABLES: std::sync::OnceLock<(Vec<u8>, Vec<u16>)> = std::sync::OnceLock::new();

fn gf_tables() -> &'static (Vec<u8>, Vec<u16>) {
    TABLES.get_or_init(|| {
        let mut exp = vec![0u8; RS_SIZE + 1];
        let mut log = vec![0u16; RS_SIZE + 1];
        let mut x: u8 = 1;
        let mut y: u16 = 1;
        exp[RS_SIZE] = 0;
        for i in 0..RS_SIZE {
            exp[i] = x;
            y <<= 1;
            if y & 0x100 != 0 {
                y ^= RS_MODULUS;
            }
            y %= 0x100;
            x = y as u8;
        }
        for (i, &e) in exp.iter().enumerate() {
            if i <= RS_SIZE {
                log[e as usize] = i as u16;
            }
        }
        (exp, log)
    })
}

#[inline]
fn gf_mul(a: u8, b: u8, exp: &[u8], log: &[u16]) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        exp[((log[a as usize] + log[b as usize]) % RS_SIZE as u16) as usize]
    }
}

/// GF(256) matrix inversion (Gauss-Jordan, port of matrix_inv_gf256).
fn matrix_inv_gf256(matrix: &mut [Vec<u8>]) -> Result<(), ()> {
    let n = matrix.len();
    if n == 0 || n >= 0x100 {
        return Err(());
    }
    let (exp, log) = gf_tables();

    let mut indxc = vec![0usize; n];
    let mut indxr = vec![0usize; n];
    let mut ipiv = vec![0usize; n];

    for i in 0..n {
        let mut big: u8 = 0;
        let mut irow = 0usize;
        let mut icol = 0usize;
        for j in 0..n {
            if ipiv[j] != 1 {
                for k in 0..n {
                    if ipiv[k] == 0 {
                        if matrix[j][k] >= big {
                            big = matrix[j][k];
                            irow = j;
                            icol = k;
                        }
                    } else if ipiv[k] > 1 {
                        return Err(());
                    }
                }
            }
        }
        ipiv[icol] += 1;

        if irow != icol {
            for l in 0..n {
                let tmp = matrix[irow][l];
                matrix[irow][l] = matrix[icol][l];
                matrix[icol][l] = tmp;
            }
        }
        indxr[i] = irow;
        indxc[i] = icol;
        if matrix[icol][icol] == 0 {
            return Err(());
        }
        let pivinv = (RS_SIZE as u16) - log[matrix[icol][icol] as usize];
        matrix[icol][icol] = 1;
        for l in 0..n {
            if matrix[icol][l] != 0 {
                matrix[icol][l] = exp[(((log[matrix[icol][l] as usize] + pivinv) as usize) % RS_SIZE)];
            }
        }
        for ll in 0..n {
            if ll != icol {
                let dum = matrix[ll][icol];
                matrix[ll][icol] = 0;
                if dum != 0 {
                    for l in 0..n {
                        if matrix[icol][l] != 0 {
                            matrix[ll][l] ^= gf_mul(matrix[icol][l], dum, &exp, &log);
                        }
                    }
                }
            }
        }
    }

    for l in (0..n).rev() {
        if indxr[l] != indxc[l] {
            for k in 0..n {
                let tmp = matrix[k][indxr[l]];
                matrix[k][indxr[l]] = matrix[k][indxc[l]];
                matrix[k][indxc[l]] = tmp;
            }
        }
    }

    Ok(())
}

/// Reed-Solomon FEC codec (rs_fec_t).
pub struct RsFec {
    pub m: usize,
    pub k: usize,
    en_gm: Vec<Vec<u8>>,
}

impl RsFec {
    /// Create a decoder (rs_fec_new).
    pub fn new(data_pkt_num: usize, fec_pkt_num: usize) -> Option<RsFec> {
        gf_tables();
        let k = data_pkt_num;
        let m = fec_pkt_num;

        let mut en_gm = vec![vec![0u8; k]; m];
        if k == 100 && m == 5 {
            for i in 0..m {
                for j in 0..k {
                    en_gm[i][j] = get_g_coefficient(i, j);
                }
            }
        } else {
            // Vandermonde fallback
            let mut en_left = vec![vec![0u8; k]; m];
            let mut en_right = vec![vec![0u8; k]; k];
            let (exp, _log) = gf_tables();
            for i in 0..m {
                let _i = k + i;
                for j in 0..k {
                    en_left[i][j] = exp[((_i * j) % RS_SIZE)];
                }
            }
            for i in 0..k {
                for j in 0..k {
                    en_right[i][j] = exp[((i * j) % RS_SIZE)];
                }
            }
            matrix_inv_gf256(&mut en_right).ok()?;
            // en_GM = en_left * en_right
            let (exp, log) = gf_tables();
            for i in 0..m {
                for j in 0..k {
                    let mut acc: u8 = 0;
                    for kk in 0..k {
                        acc ^= gf_mul(en_left[i][kk], en_right[kk][j], exp, log);
                    }
                    en_gm[i][j] = acc;
                }
            }
        }

        Some(RsFec { m, k, en_gm })
    }

    /// Decode lost packets (rs_fec_decode).
    /// `lost_map[i] == 1` means received. On success the lost data entries of
    /// `data` are filled in-place.
    pub fn decode(
        &self,
        data: &mut [Vec<u8>],
        fec_data: &[&[u8]],
        lost_map: &mut [i32],
        data_len: usize,
    ) -> Result<(), ()> {
        let n = self.k + self.m;
        let (exp, log) = gf_tables();

        let mut de_subgm = vec![vec![0u8; self.k]; self.k];
        let mut lost_pkt_id: Vec<usize> = Vec::new();
        let mut recv_count = 0usize;
        let mut lost_pkt_cnt = 0usize;

        for i in 0..self.k {
            if lost_map[i] == 1 {
                de_subgm[recv_count][i] = 1;
                recv_count += 1;
            } else if lost_pkt_cnt < self.m {
                lost_pkt_id.push(i);
                lost_pkt_cnt += 1;
            } else {
                return Err(());
            }
        }

        for i in self.k..n {
            if lost_map[i] == 1 {
                if recv_count < self.k {
                    for j in 0..self.k {
                        de_subgm[recv_count][j] = self.en_gm[i - self.k][j];
                    }
                    recv_count += 1;
                } else {
                    break;
                }
            }
        }

        matrix_inv_gf256(&mut de_subgm)?;

        // Copy received rows out of `data` so the recovered rows can be
        // written back without borrow conflicts.
        let mut recv_rows: Vec<Vec<u8>> = Vec::with_capacity(self.k);
        {
            let mut tmp_count = 0usize;
            for i in 0..n {
                if lost_map[i] == 1 {
                    if i < self.k {
                        recv_rows.push(data[i].clone());
                    } else {
                        recv_rows.push(fec_data[i - self.k].to_vec());
                    }
                    tmp_count += 1;
                }
                if tmp_count == self.k {
                    break;
                }
            }
        }

        for &cur_lost_pkt in &lost_pkt_id {
            data[cur_lost_pkt].clear();
            data[cur_lost_pkt].resize(data_len, 0);
            for r in 0..data_len {
                for l in 0..self.k {
                    if de_subgm[cur_lost_pkt][l] != 0 && recv_rows[l][r] != 0 {
                        data[cur_lost_pkt][r] ^= gf_mul(de_subgm[cur_lost_pkt][l], recv_rows[l][r], exp, log);
                    }
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_tables_roundtrip() {
        let (exp, log) = gf_tables();
        assert_eq!(exp[0], 1);
        assert_eq!(log[1], 0);
        // exp/log inverse property
        for i in 1..RS_SIZE {
            let v = exp[i];
            assert_eq!(log[v as usize] as usize, i);
        }
    }

    #[test]
    fn matrix_invert_identity() {
        let mut m = vec![vec![0u8; 3]; 3];
        m[0][0] = 1;
        m[1][1] = 1;
        m[2][2] = 1;
        assert!(matrix_inv_gf256(&mut m).is_ok());
        assert_eq!(m[0][0], 1);
        assert_eq!(m[1][1], 1);
    }

    #[test]
    fn k100m5_decoder_created() {
        assert!(RsFec::new(100, 5).is_some());
        assert!(RsFec::new(10, 2).is_some());
    }
}
