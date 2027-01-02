//! Limits on serialized AMF values, checked before they are decoded.
//!
//! The decoders in `flash_lso` call themselves for every level of nesting, and
//! copy a string or class definition in full wherever it is referred to. Data
//! made for it can so overflow the stack, or use all memory.

use flash_lso::types::AMFVersion;
use ruffle_rtmfp::util::Reader;

pub struct Limits {
    /// How many objects and arrays may be inside each other.
    pub depth: usize,
    /// How many bytes the copies of strings and class definitions may take.
    pub copied: usize,
}

/// For a value that another player sends, and that is decoded unasked.
pub const MESSAGE: Limits = Limits {
    depth: 128,
    copied: 16 << 20,
};

/// For a value that a script reads.
pub const READ_OBJECT: Limits = Limits {
    depth: 512,
    copied: 256 << 20,
};

/// What a class definition in AMF3 says about the objects that use it.
#[derive(Clone, Copy)]
struct Traits {
    properties: usize,
    dynamic: bool,
    /// The bytes in the names of the class and its properties.
    names: usize,
}

struct Scanner<'a> {
    reader: Reader<'a>,
    traits: Vec<Traits>,
    /// The length of every string that can be referred to.
    strings: Vec<usize>,
    limits: &'a Limits,
    copied: usize,
}

/// Whether `data` starts with a whole value that is within `limits`.
pub fn is_within(data: &[u8], version: AMFVersion, limits: &Limits) -> bool {
    let mut scanner = Scanner::new(data, limits);
    match version {
        AMFVersion::AMF0 => scanner.amf0(0),
        AMFVersion::AMF3 => scanner.amf3(0),
    }
    .is_some()
}

impl<'a> Scanner<'a> {
    fn new(data: &'a [u8], limits: &'a Limits) -> Self {
        Self {
            reader: Reader::new(data),
            traits: vec![],
            strings: vec![],
            limits,
            copied: 0,
        }
    }

    fn copy(&mut self, len: usize) -> Option<()> {
        self.copied = self.copied.checked_add(len)?;
        (self.copied <= self.limits.copied).then_some(())
    }

    /// The depth of what is in a container that is itself at `depth`.
    fn enter(&self, depth: usize) -> Option<usize> {
        (depth < self.limits.depth).then_some(depth + 1)
    }

    fn skip(&mut self, len: usize) -> Option<()> {
        self.reader.bytes(len).map(|_| ())
    }

    fn amf0(&mut self, depth: usize) -> Option<()> {
        match self.reader.u8()? {
            // A number.
            0x00 => self.skip(8),
            // A boolean.
            0x01 => self.skip(1),
            // A string.
            0x02 => self.amf0_string(),
            // An object.
            0x03 => self.amf0_properties(depth),
            // A reference.
            0x07 => self.skip(2),
            // An associative array, with a length that is only a hint.
            0x08 => {
                self.skip(4)?;
                self.amf0_properties(depth)
            }
            // An array.
            0x0a => {
                let depth = self.enter(depth)?;
                let len = self.reader.u32()?;
                for _ in 0..len {
                    self.amf0(depth)?;
                }
                Some(())
            }
            // A date.
            0x0b => self.skip(10),
            // A long string, or XML.
            0x0c | 0x0f => {
                let len = self.reader.u32()?;
                self.skip(usize::try_from(len).ok()?)
            }
            // An object of a class.
            0x10 => {
                self.amf0_string()?;
                self.amf0_properties(depth)
            }
            // A value in AMF3.
            0x11 => self.amf3(depth),
            // A movie clip, the end of an object, and a record set, which are
            // not values.
            0x04 | 0x09 | 0x0e => None,
            // Null, undefined, and anything unknown, which hold nothing.
            _ => Some(()),
        }
    }

    fn amf0_string(&mut self) -> Option<()> {
        let len = self.reader.u16()?;
        self.skip(usize::from(len))
    }

    fn amf0_properties(&mut self, depth: usize) -> Option<()> {
        let depth = self.enter(depth)?;
        loop {
            self.amf0_string()?;
            if self.reader.peek_u8()? == 0x09 {
                return self.skip(1);
            }
            self.amf0(depth)?;
        }
    }

    fn amf3(&mut self, depth: usize) -> Option<()> {
        match self.reader.u8()? {
            // Undefined, null, false and true.
            0x00..=0x03 => Some(()),
            // An integer.
            0x04 => self.amf3_int().map(|_| ()),
            // A number.
            0x05 => self.skip(8),
            // A string.
            0x06 => self.amf3_string().map(|_| ()),
            // XML, and a byte array.
            0x07 | 0x0b | 0x0c => match self.amf3_length()? {
                Some(len) => self.skip(len),
                None => Some(()),
            },
            // A date.
            0x08 => match self.amf3_length()? {
                Some(_) => self.skip(8),
                None => Some(()),
            },
            // An array: properties up to an empty name, then values.
            0x09 => {
                let Some(len) = self.amf3_length()? else {
                    return Some(());
                };
                let depth = self.enter(depth)?;
                self.amf3_properties(depth)?;
                self.amf3_values(len, depth)
            }
            0x0a => self.amf3_object(depth),
            // A vector of int or uint.
            0x0d | 0x0e => self.amf3_numbers(4),
            // A vector of Number.
            0x0f => self.amf3_numbers(8),
            // A vector of objects.
            0x10 => {
                let Some(len) = self.amf3_length()? else {
                    return Some(());
                };
                let depth = self.enter(depth)?;
                self.skip(1)?;
                self.amf3_string()?;
                self.amf3_values(len, depth)
            }
            // A dictionary.
            0x11 => {
                let Some(len) = self.amf3_length()? else {
                    return Some(());
                };
                let depth = self.enter(depth)?;
                self.skip(1)?;
                self.amf3_values(len.checked_mul(2)?, depth)
            }
            _ => None,
        }
    }

    /// An unsigned integer of up to four bytes.
    fn amf3_int(&mut self) -> Option<u32> {
        let mut value = 0;
        for _ in 0..3 {
            let byte = self.reader.u8()?;
            value = (value << 7) | u32::from(byte & 0x7f);
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        value = (value << 8) | u32::from(self.reader.u8()?);
        // NOTE: This is how `flash_lso` reads an integer with the top bit set.
        // Reading it in another way would find other values than it does.
        if value & (1 << 28) != 0 {
            value = (value << 1) | 1;
        }
        Some(value)
    }

    /// A length, or `None` inside for a reference to an earlier value.
    fn amf3_length(&mut self) -> Option<Option<usize>> {
        let value = self.amf3_int()?;
        Some((value & 1 != 0).then_some(value as usize >> 1))
    }

    /// Returns the length of the string.
    fn amf3_string(&mut self) -> Option<usize> {
        let value = self.amf3_int()?;
        let index = value as usize >> 1;
        if value & 1 == 0 {
            let len = *self.strings.get(index)?;
            self.copy(len)?;
            return Some(len);
        }
        let len = index;
        self.skip(len)?;
        // NOTE: Empty strings are not kept for references.
        if len != 0 {
            self.strings.push(len);
        }
        Some(len)
    }

    fn amf3_values(&mut self, count: usize, depth: usize) -> Option<()> {
        for _ in 0..count {
            self.amf3(depth)?;
        }
        Some(())
    }

    fn amf3_properties(&mut self, depth: usize) -> Option<()> {
        while self.amf3_string()? != 0 {
            self.amf3(depth)?;
        }
        Some(())
    }

    fn amf3_numbers(&mut self, size: usize) -> Option<()> {
        match self.amf3_length()? {
            Some(len) => self.skip(len.checked_mul(size)?.checked_add(1)?),
            None => Some(()),
        }
    }

    fn amf3_object(&mut self, depth: usize) -> Option<()> {
        let header = self.amf3_int()?;
        if header & 1 == 0 {
            return Some(());
        }
        let depth = self.enter(depth)?;
        let traits = if header & 2 == 0 {
            *self.traits.get(header as usize >> 2)?
        } else {
            // NOTE: Only its class knows how to read an externalizable object.
            if header & 4 != 0 {
                return None;
            }
            let mut traits = Traits {
                properties: header as usize >> 4,
                dynamic: header & 8 != 0,
                names: self.amf3_string()?,
            };
            for _ in 0..traits.properties {
                traits.names = traits.names.checked_add(self.amf3_string()?)?;
            }
            self.traits.push(traits);
            traits
        };
        self.copy(traits.names)?;
        self.amf3_values(traits.properties, depth)?;
        if traits.dynamic {
            self.amf3_properties(depth)?;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flash_lso::amf0::read::AMF0Decoder;
    use flash_lso::amf3::read::AMF3Decoder;
    use flash_lso::types::Value;
    use rand::rngs::SmallRng;
    use rand::{RngExt, SeedableRng};

    fn nests_within(data: &[u8], depth: usize) -> bool {
        let limits = Limits {
            depth,
            copied: usize::MAX,
        };
        is_within(data, AMFVersion::AMF0, &limits)
    }

    /// How deeply the objects and arrays of a decoded value nest.
    fn depth_of(value: &Value) -> usize {
        let deepest = |values: &mut dyn Iterator<Item = &Value>| {
            1 + values.map(depth_of).max().unwrap_or_default()
        };
        match value {
            Value::AMF3(value) => depth_of(value),
            Value::Object { data, .. } => deepest(&mut data.elements.iter().map(|e| &e.value)),
            Value::StrictArray { values, .. } => deepest(&mut values.iter()),
            Value::ECMAArray { data, .. } => deepest(
                &mut data
                    .dense
                    .iter()
                    .chain(data.elements.iter().map(|e| &e.value)),
            ),
            Value::VectorObject { data, .. } => deepest(&mut data.values.iter()),
            Value::Dictionary { data, .. } => {
                deepest(&mut data.elements.iter().flat_map(|e| [&e.key, &e.value]))
            }
            _ => 0,
        }
    }

    /// Writes a random value, with at most `levels` more levels in it.
    fn write_random(rng: &mut SmallRng, out: &mut Vec<u8>, amf3: bool, levels: usize) {
        let nesting: &[u8] = if amf3 {
            &[0x09, 0x0a, 0x10, 0x11]
        } else {
            &[0x03, 0x08, 0x0a, 0x10, 0x11]
        };
        let marker = if levels > 0 && rng.random() {
            nesting[rng.random_range(0..nesting.len())]
        } else {
            loop {
                let marker = rng.random_range(0..=0x12);
                if (!amf3 && marker == 0x11) || !nesting.contains(&marker) {
                    break marker;
                }
            }
        };
        out.push(marker);
        let count = rng.random_range(0..3u8);
        let inner = levels.saturating_sub(1);
        // In AMF3, a length has the lowest bit set.
        let length = (count << 1) | 1;
        if !amf3 {
            match marker {
                0x00 => out.extend([0; 8]),
                0x01 => out.push(1),
                0x02 => out.extend([0, 1, b'a']),
                0x03 | 0x08 | 0x10 => {
                    match marker {
                        0x08 => out.extend([0, 0, 0, count]),
                        0x10 => out.extend([0, 1, b'C']),
                        _ => {}
                    }
                    for _ in 0..count {
                        out.extend([0, 1, b'a']);
                        write_random(rng, out, false, inner);
                    }
                    out.extend([0, 0, 9]);
                }
                0x07 => out.extend([0, 0]),
                0x0a => {
                    out.extend([0, 0, 0, count]);
                    for _ in 0..count {
                        write_random(rng, out, false, inner);
                    }
                }
                0x0b => out.extend([0; 10]),
                0x0c | 0x0f => out.extend([0, 0, 0, 1, b'a']),
                0x11 => write_random(rng, out, true, levels),
                _ => {}
            }
            return;
        }
        match marker {
            0x04 => out.extend([0xff, 0xff, 0xff, 0xff]),
            0x05 => out.extend([0; 8]),
            0x06 | 0x07 | 0x0b | 0x0c => out.extend([3, b'a']),
            0x08 => out.extend([1, 0, 0, 0, 0, 0, 0, 0, 0]),
            0x09 => {
                out.push(length);
                for _ in 0..rng.random_range(0..3) {
                    out.extend([3, b'a']);
                    write_random(rng, out, true, inner);
                }
                out.push(1);
                for _ in 0..count {
                    write_random(rng, out, true, inner);
                }
            }
            0x0a => {
                // The definition of a class, or a reference to the first one.
                let (properties, dynamic) = if rng.random() {
                    let dynamic = rng.random::<bool>();
                    out.push((count << 4) | (u8::from(dynamic) << 3) | 0b011);
                    out.push(1);
                    for _ in 0..count {
                        out.extend([3, b'p']);
                    }
                    (count, dynamic)
                } else {
                    out.push(0b01);
                    (count, rng.random())
                };
                for _ in 0..properties {
                    write_random(rng, out, true, inner);
                }
                if dynamic {
                    out.extend([3, b'd']);
                    write_random(rng, out, true, inner);
                    out.push(1);
                }
            }
            0x0d | 0x0e => {
                out.extend([length, 0]);
                out.extend(std::iter::repeat_n(0, usize::from(count) * 4));
            }
            0x0f => {
                out.extend([length, 0]);
                out.extend(std::iter::repeat_n(0, usize::from(count) * 8));
            }
            0x10 => {
                out.extend([length, 0, 1]);
                for _ in 0..count {
                    write_random(rng, out, true, inner);
                }
            }
            0x11 => {
                out.extend([length, 0]);
                for _ in 0..count * 2 {
                    write_random(rng, out, true, inner);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn finds_the_values_that_the_decoder_finds() {
        let mut rng = SmallRng::seed_from_u64(0);
        let unlimited = Limits {
            depth: usize::MAX,
            copied: usize::MAX,
        };
        let mut depths = [0; 8];
        for round in 0..200_000 {
            let mut data = vec![];
            write_random(&mut rng, &mut data, false, 6);
            // Most rounds also break the data somewhere.
            for _ in 0..round % 4 {
                let at = rng.random_range(0..data.len());
                data[at] = rng.random();
            }

            let decoded = AMF0Decoder::default().parse_single_element(&data);
            let mut scanner = Scanner::new(&data, &unlimited);
            let scanned = scanner.amf0(0);
            if let Ok((rest, value)) = decoded {
                let depth = depth_of(&value);
                assert_eq!(scanned, Some(()), "{data:x?}");
                assert_eq!(scanner.reader.remaining(), rest.len(), "{data:x?}");
                assert!(nests_within(&data, depth), "{data:x?}");
                assert!(depth == 0 || !nests_within(&data, depth - 1), "{data:x?}");
                depths[depth.min(7)] += 1;
            }
        }
        assert!(depths[..=6].iter().all(|&count| count > 100), "{depths:?}");
    }

    #[test]
    fn every_kind_of_nesting_has_the_same_limit() {
        // What opens each level, and what closes it.
        let cases: [(&[u8], &[u8], &[u8]); 10] = [
            (b"", b"\x03\0\x01a", b"\0\0\x09"),
            (b"", b"\x08\0\0\0\0\0\x01a", b"\0\0\x09"),
            (b"", b"\x0a\0\0\0\x01", b""),
            (b"", b"\x10\0\0\0\x01a", b"\0\0\x09"),
            // An array with one value, and one with a property.
            (b"\x11", b"\x09\x03\x01", b""),
            (b"\x11", b"\x09\x01\x03a", b"\x01"),
            // An object with a property of its class, and a dynamic one.
            (b"\x11", b"\x0a\x13\x01\x03a", b""),
            (b"\x11", b"\x0a\x0b\x01\x03a", b"\x01"),
            // A vector of objects, and a dictionary.
            (b"\x11", b"\x10\x03\0\x01", b""),
            (b"\x11", b"\x11\x03\0\x01", b""),
        ];
        for (start, open, close) in cases {
            let nested = |levels: usize| {
                // A null, which has another marker in each format.
                let null = if start.is_empty() { b"\x05" } else { b"\x01" };
                [
                    start,
                    &open.repeat(levels),
                    &null[..],
                    &close.repeat(levels),
                ]
                .concat()
            };
            assert!(
                nests_within(&nested(MESSAGE.depth), MESSAGE.depth),
                "{open:x?}"
            );
            assert!(
                !nests_within(&nested(MESSAGE.depth + 1), MESSAGE.depth),
                "{open:x?}"
            );
            assert!(!nests_within(&nested(200_000), MESSAGE.depth), "{open:x?}");
            let deepest = nested(MESSAGE.depth);
            let (rest, value) = AMF0Decoder::default()
                .parse_single_element(&deepest)
                .ok()
                .unwrap();
            assert_eq!(
                (rest.len(), depth_of(&value)),
                (0, MESSAGE.depth),
                "{open:x?}"
            );
        }
    }

    #[test]
    fn a_count_that_the_data_does_not_hold() {
        for data in [
            &b"\x0a\xff\xff\xff\xff\x05"[..],
            b"\x11\x09\xff\xff\xff\xff\x01\x01",
            b"\x11\x10\xff\xff\xff\xff\0\x01\x01",
            b"\x11\x11\xff\xff\xff\xff\0\x01",
            b"",
        ] {
            assert!(!nests_within(data, MESSAGE.depth), "{data:x?}");
        }
    }

    #[test]
    fn repeated_strings_and_classes_count_in_full() {
        let limits = Limits {
            depth: 2,
            copied: 50,
        };
        let within = |data: &[u8]| is_within(data, AMFVersion::AMF3, &limits);
        // An array of a string of 10 bytes, and references to it.
        let strings = |count: u8| {
            let mut data = vec![0x09, ((count + 1) << 1) | 1, 1, 6, 21];
            data.extend([b'a'; 10]);
            data.extend([6, 0].repeat(count.into()));
            data
        };
        assert!(within(&strings(5)));
        assert!(!within(&strings(6)));
        // An array of objects of one class, whose name takes 5 bytes and its
        // property's another 5.
        let objects = |count: u8| {
            let mut data = vec![0x09, (count << 1) | 1, 1];
            data.extend(b"\x0a\x13\x0bclass\x0bvalue\x01");
            data.extend([0x0a, 0x01, 0x01].repeat(usize::from(count) - 1));
            data
        };
        assert!(within(&objects(5)));
        assert!(!within(&objects(6)));
        // The whole of each is a value that the decoder reads.
        for data in [strings(5), objects(5)] {
            let (rest, _) = AMF3Decoder::default()
                .parse_single_element(&data)
                .ok()
                .unwrap();
            assert!(rest.is_empty());
        }
        // A reference to a string that is not there.
        assert!(!within(&[6, 0]));
    }
}
