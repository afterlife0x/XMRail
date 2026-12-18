//! A signed Monero transaction, read from its bytes before anyone sends it.
//!
//! A seller hands its upfront fee to the maker as a signed transaction
//! (PROTOCOL.md §8.1). The maker checks here that it pays what was agreed. A
//! Monero node checks the rest (signatures, inputs, network fee) when the
//! maker sends it. Only the format in use is read: version 2, with CLSAG
//! signatures and Bulletproofs+.

use sha3::{Digest, Keccak256};

use crate::{
    keys::{PublicKey, SecretKey},
    xmr_scan::{decode_output, parse_extra, EncodedOutput, TxKeys},
};

/// The largest transaction accepted. One that pays a fee has a few inputs and
/// two outputs: about 2 KB.
pub const MAX_TX_BYTES: usize = 30_000;

const RCT_BULLETPROOF_PLUS: u8 = 6;

#[derive(Clone, Debug)]
pub struct SignedTx {
    /// The transaction id, hex.
    pub txid: String,
    pub unlock_time: u64,
    /// The outputs it spends.
    pub key_images: Vec<[u8; 32]>,
    keys: TxKeys,
    outputs: Vec<EncodedOutput>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a Monero transaction in the current format: {0}")]
pub struct Malformed(&'static str);

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], Malformed> {
        let end = self.at.checked_add(n).ok_or(Malformed("truncated"))?;
        let part = self.data.get(self.at..end).ok_or(Malformed("truncated"))?;
        self.at = end;
        Ok(part)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    fn byte(&mut self) -> Result<u8, Malformed> {
        Ok(self.array::<1>()?[0])
    }

    /// Canonical, as nodes require: no trailing zero byte, no overflow.
    fn varint(&mut self) -> Result<u64, Malformed> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            let bits = u64::from(byte & 0x7f);
            if (bits << shift) >> shift != bits || (byte == 0 && shift > 0) {
                return Err(Malformed("number"));
            }
            value |= bits << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Malformed("number"))
    }

    /// The length of a list whose items take at least `size` bytes each, so
    /// that a small message never makes us allocate a lot.
    fn count(&mut self, size: usize) -> Result<usize, Malformed> {
        let n = usize::try_from(self.varint()?).map_err(|_| Malformed("length"))?;
        if n > (self.data.len() - self.at) / size {
            return Err(Malformed("length"));
        }
        Ok(n)
    }
}

impl SignedTx {
    pub fn parse(data: &[u8]) -> Result<Self, Malformed> {
        if data.len() > MAX_TX_BYTES {
            return Err(Malformed("too large"));
        }
        let mut r = Reader { data, at: 0 };
        if r.varint()? != 2 {
            return Err(Malformed("version"));
        }
        let unlock_time = r.varint()?;
        let inputs = r.count(35)?;
        let mut key_images = Vec::with_capacity(inputs);
        for _ in 0..inputs {
            if r.byte()? != 0x02 || r.varint()? != 0 {
                return Err(Malformed("input"));
            }
            for _ in 0..r.count(1)? {
                r.varint()?;
            }
            key_images.push(r.array()?);
        }
        let mut targets = Vec::new();
        for _ in 0..r.count(34)? {
            if r.varint()? != 0 {
                return Err(Malformed("output amount"));
            }
            targets.push(match r.byte()? {
                0x02 => (r.array()?, None),
                0x03 => (r.array()?, Some(r.byte()?)),
                _ => return Err(Malformed("output")),
            });
        }
        let extra = r.count(1)?;
        let keys = parse_extra(r.take(extra)?);
        let prefix_end = r.at;

        if r.byte()? != RCT_BULLETPROOF_PLUS {
            return Err(Malformed("RingCT type"));
        }
        r.varint()?; // the network fee
        let mut amounts = Vec::with_capacity(targets.len());
        for _ in &targets {
            amounts.push(r.array::<8>()?);
        }
        let mut outputs = Vec::with_capacity(targets.len());
        for (index, ((key, view_tag), ecdh_amount)) in targets.into_iter().zip(amounts).enumerate() {
            outputs.push(EncodedOutput { index: index as u64, key, view_tag, ecdh_amount, commitment: r.array()? });
        }
        let base_end = r.at;
        if key_images.is_empty() || outputs.is_empty() || base_end == data.len() {
            return Err(Malformed("incomplete"));
        }
        let keccak = |part: &[u8]| <[u8; 32]>::from(Keccak256::digest(part));
        let parts = [&data[..prefix_end], &data[prefix_end..base_end], &data[base_end..]].map(keccak);
        Ok(Self { txid: hex::encode(keccak(&parts.concat())), unlock_time, key_images, keys, outputs })
    }

    /// What it pays to the address with spend key `spend`, whose wallet has the
    /// view secret `view`: for a subaddress, its own spend key and the main
    /// view secret. Each one-time key counts once, as it can be spent once.
    pub fn pays(&self, view: &SecretKey, spend: &PublicKey) -> u64 {
        let mut seen = std::collections::HashSet::new();
        self.outputs
            .iter()
            .filter(|o| seen.insert(o.key))
            .filter_map(|o| decode_output(view, spend, &self.keys, o))
            .fold(0, u64::saturating_add)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One input, two outputs; nothing in it is signed.
    fn sample() -> Vec<u8> {
        let mut tx = vec![2, 0, 1, 2, 0, 2, 0x85, 0x01, 7];
        tx.extend([9; 32]);
        tx.push(2);
        for k in [1, 2] {
            tx.extend([0, 3]);
            tx.extend([k; 32]);
            tx.push(k);
        }
        tx.extend([33, 1]);
        tx.extend([5; 32]);
        tx.extend([6, 0x90, 0x4e]);
        tx.extend([3; 16]);
        tx.extend([4; 64]);
        tx.extend([8; 100]);
        tx
    }

    #[test]
    fn a_transaction_is_read_and_nothing_else_panics() {
        let tx = sample();
        let read = SignedTx::parse(&tx).unwrap();
        assert_eq!((read.unlock_time, read.key_images.len(), read.outputs.len()), (0, 1, 2));
        assert_eq!(read.keys.main, vec![[5; 32]]);
        // Cut short before the proofs, it is refused; every other byte string
        // is read or refused.
        for cut in 0..=tx.len() - 100 {
            assert!(SignedTx::parse(&tx[..cut]).is_err(), "cut at {cut}");
        }
        for i in 0..tx.len() {
            for x in [0x01, 0x7f, 0x80, 0xff] {
                let mut bad = tx.clone();
                bad[i] ^= x;
                if let Ok(t) = SignedTx::parse(&bad) {
                    assert_ne!(t.txid, read.txid, "byte {i}");
                }
            }
        }
        assert!(SignedTx::parse(&vec![2; MAX_TX_BYTES + 1]).is_err());
        // A huge count allocates nothing.
        assert!(SignedTx::parse(&[2, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]).is_err());
    }
}
