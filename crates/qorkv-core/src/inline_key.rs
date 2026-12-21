use std::borrow::Borrow;
use std::fmt;
use std::hash::{Hash, Hasher};

/// Maximum UTF-8 byte length stored inline without any heap allocation (inspired by Valkey 8/9 embstr).
pub const INLINE_KEY_CAP: usize = 24;

/// Cache-friendly key representation: keys <= 24 bytes live inline on the stack/bucket
/// with zero heap allocation; longer keys spill transparently to `Box<str>`.
#[derive(Clone, Debug)]
pub enum InlineKey {
    Inline { len: u8, buf: [u8; INLINE_KEY_CAP] },
    Heap(Box<str>),
}

impl InlineKey {
    #[inline]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Inline { len, buf } => {
                // Invariant: constructed exclusively from valid UTF-8 `&str` slices.
                std::str::from_utf8(&buf[..(*len as usize)]).unwrap_or("")
            }
            Self::Heap(s) => s,
        }
    }

    #[inline]
    pub fn is_inline(&self) -> bool {
        matches!(self, Self::Inline { .. })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.as_str().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl From<&str> for InlineKey {
    #[inline]
    fn from(s: &str) -> Self {
        let bytes = s.as_bytes();
        if bytes.len() <= INLINE_KEY_CAP {
            let mut buf = [0u8; INLINE_KEY_CAP];
            buf[..bytes.len()].copy_from_slice(bytes);
            Self::Inline {
                len: bytes.len() as u8,
                buf,
            }
        } else {
            Self::Heap(Box::from(s))
        }
    }
}

impl From<String> for InlineKey {
    #[inline]
    fn from(s: String) -> Self {
        if s.len() <= INLINE_KEY_CAP {
            Self::from(s.as_str())
        } else {
            Self::Heap(s.into_boxed_str())
        }
    }
}

impl Borrow<str> for InlineKey {
    #[inline]
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for InlineKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for InlineKey {}

impl Hash for InlineKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl fmt::Display for InlineKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashbrown::HashMap;

    #[test]
    fn inline_key_avoids_heap_for_short_keys_and_borrows_str() {
        let short = InlineKey::from("item:42:price");
        assert!(short.is_inline());
        assert_eq!(short.as_str(), "item:42:price");

        let long = InlineKey::from("tenant_a:catalog:category:electronics:page:42");
        assert!(!long.is_inline());
        assert_eq!(
            long.as_str(),
            "tenant_a:catalog:category:electronics:page:42"
        );

        let mut map: HashMap<InlineKey, u64> = HashMap::new();
        map.insert(short, 100);
        map.insert(long, 200);

        assert_eq!(map.get("item:42:price"), Some(&100));
        assert_eq!(
            map.get("tenant_a:catalog:category:electronics:page:42"),
            Some(&200)
        );
    }
}
