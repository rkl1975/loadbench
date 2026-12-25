use std::convert::Infallible;

use super::*;

struct MaxRng;

impl rand::TryRng for MaxRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(u32::MAX)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(u64::MAX)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst.fill(u8::MAX);
        Ok(())
    }
}

#[test]
fn zipf_inverse_cdf_fallback_can_select_final_row() {
    let n = MAX_EXACT_ZIPF_CDF + 1;
    for exponent in [0.5, 1.0, 1.5] {
        let mut rng = MaxRng;
        assert_eq!(
            sample_zipf(n, exponent, None, &mut rng),
            n - 1,
            "exponent {exponent}"
        );
    }
}
