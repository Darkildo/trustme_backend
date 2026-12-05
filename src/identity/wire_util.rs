//! Разбор байтовых форматов идентичности: big-endian, длины префиксом,
//! строгий конец без хвоста. Любая нехватка байт — `Malformed`, не паника.

use super::{IdentityError, Result};

/// Курсор по недоверенным байтам.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub(crate) fn position(&self) -> usize {
        self.pos
    }

    pub(crate) fn take(&mut self, len: usize, what: &'static str) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(IdentityError::Malformed(what))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(IdentityError::Malformed(what))?;
        self.pos = end;
        Ok(slice)
    }

    pub(crate) fn array<const N: usize>(&mut self, what: &'static str) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N, what)?);
        Ok(out)
    }

    pub(crate) fn u8(&mut self, what: &'static str) -> Result<u8> {
        Ok(self.take(1, what)?[0])
    }

    pub(crate) fn u16(&mut self, what: &'static str) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array(what)?))
    }

    pub(crate) fn u32(&mut self, what: &'static str) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array(what)?))
    }

    pub(crate) fn u64(&mut self, what: &'static str) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array(what)?))
    }

    pub(crate) fn i64(&mut self, what: &'static str) -> Result<i64> {
        Ok(i64::from_be_bytes(self.array(what)?))
    }

    /// `u8(key_type) ‖ len16(key) ‖ key`.
    pub(crate) fn labeled_key(&mut self, what: &'static str) -> Result<(u8, &'a [u8])> {
        let key_type = self.u8(what)?;
        let len = usize::from(self.u16(what)?);
        Ok((key_type, self.take(len, what)?))
    }

    pub(crate) fn finish(&self, what: &'static str) -> Result<()> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(IdentityError::Malformed(what))
        }
    }
}

/// Дописать `u8(key_type) ‖ len16(key) ‖ key`. Ключи здесь — не длиннее
/// 64 байт, поэтому длина в `u16` помещается всегда.
pub(crate) fn put_labeled_key(out: &mut Vec<u8>, key_type: u8, key: &[u8]) {
    out.push(key_type);
    out.extend_from_slice(&(key.len() as u16).to_be_bytes());
    out.extend_from_slice(key);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_input_is_malformed_not_a_panic() {
        let mut reader = Reader::new(&[1, 2, 3]);
        assert_eq!(reader.u16("a").unwrap(), 0x0102);
        assert_eq!(reader.u16("b"), Err(IdentityError::Malformed("b")));
        assert_eq!(reader.u32("c"), Err(IdentityError::Malformed("c")));
        assert_eq!(
            reader.take(usize::MAX, "d"),
            Err(IdentityError::Malformed("d"))
        );
        assert_eq!(reader.finish("tail"), Err(IdentityError::Malformed("tail")));
        assert_eq!(reader.u8("e").unwrap(), 3);
        reader.finish("tail").unwrap();
    }

    #[test]
    fn numbers_are_big_endian() {
        let bytes = [
            0, 0, 0, 0, 0, 0, 0, 7, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
        ];
        let mut reader = Reader::new(&bytes);
        assert_eq!(reader.u64("u64").unwrap(), 7);
        assert_eq!(reader.i64("i64").unwrap(), -2);
        reader.finish("tail").unwrap();
    }

    #[test]
    fn labeled_key_round_trips() {
        let mut out = Vec::new();
        put_labeled_key(&mut out, 0x02, &[9; 32]);
        assert_eq!(&out[..3], &[0x02, 0x00, 0x20]);
        let mut reader = Reader::new(&out);
        assert_eq!(reader.labeled_key("k").unwrap(), (0x02, &[9u8; 32][..]));
        reader.finish("tail").unwrap();
    }
}
