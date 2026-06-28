//! [`KvKeystore`]: a [`Keystore`] backed by a [`KeyValueStore`].
//!
//! Unlike [`ArtiNativeKeystore`](crate::ArtiNativeKeystore), which persists keys
//! as files on disk, `KvKeystore` stores them in an injected
//! [`KeyValueStore`]. This lets keys persist on platforms that have no
//! filesystem (for example, a browser/WASM build backing the store with
//! `localStorage` or IndexedDB), using exactly the same key encoding as the
//! native keystore (via the shared `encode_key_to_bytes` helper).

use std::sync::Arc;

use tor_error::{ErrorKind, HasKind};
use tor_key_forge::{EncodableItem, ErasedKey, KeystoreItemType};
use tor_persist::KeyValueStore;

use crate::keystore::arti::{decode_key_from_bytes, encode_key_to_bytes};
use crate::raw::RawEntryId;
use crate::{
    ArtiPath, Error, KeySpecifier, Keystore, KeystoreEntry, KeystoreError, KeystoreId, Result,
};

use super::KeystoreEntryResult;

/// The prefix under which `KvKeystore` stores all of its entries in the backing
/// [`KeyValueStore`].
///
/// A single store may back client state (`state:`), the directory cache
/// (`dir:`), and the keystore at once; the prefix keeps these namespaces from
/// colliding.
const KEYSTORE_PREFIX: &str = "keys:";

/// A [`Keystore`] backed by an injected [`KeyValueStore`].
///
/// Keys are encoded exactly as [`ArtiNativeKeystore`](crate::ArtiNativeKeystore)
/// encodes them on disk (via the shared `encode_key_to_bytes` helper), then
/// base64-encoded so the resulting (possibly non-UTF-8) bytes can be stored as
/// the `String` values the [`KeyValueStore`] holds. Each entry is stored under a
/// key of the form
/// `keys:<arti-path>.<item-type-extension>`, mirroring the
/// `<arti-path>.<extension>` file layout of the native keystore.
pub struct KvKeystore {
    /// The identifier of this keystore.
    id: KeystoreId,
    /// The backing key-value store.
    storage: Arc<dyn KeyValueStore>,
}

impl KvKeystore {
    /// Create a new [`KvKeystore`] with the given identifier, backed by `storage`.
    pub fn new(id: String, storage: Arc<dyn KeyValueStore>) -> Self {
        Self {
            id: KeystoreId(id),
            storage,
        }
    }

    /// Build the backing-store key for an entry.
    ///
    /// The key encodes **both** the [`ArtiPath`] and the [`KeystoreItemType`] (as
    /// its arti extension), mirroring the way the native keystore uses the item
    /// type as a file extension. Encoding the type is required: without it, two
    /// items of different types sharing a path would collide, and
    /// [`list`](Keystore::list) could not reconstruct the type.
    fn entry_key(arti_path: &ArtiPath, item_type: &KeystoreItemType) -> String {
        format!(
            "{KEYSTORE_PREFIX}{}.{}",
            arti_path.as_ref(),
            item_type.arti_extension()
        )
    }
}

impl Keystore for KvKeystore {
    fn id(&self) -> &KeystoreId {
        &self.id
    }

    fn contains(&self, key_spec: &dyn KeySpecifier, item_type: &KeystoreItemType) -> Result<bool> {
        let arti_path = key_spec
            .arti_path()
            .map_err(KvKeystoreError::ArtiPathUnavailable)?;
        let key = Self::entry_key(&arti_path, item_type);
        let exists = self
            .storage
            .get(&key)
            .map_err(KvKeystoreError::storage)?
            .is_some();
        Ok(exists)
    }

    fn get(
        &self,
        key_spec: &dyn KeySpecifier,
        item_type: &KeystoreItemType,
    ) -> Result<Option<ErasedKey>> {
        let arti_path = key_spec
            .arti_path()
            .map_err(KvKeystoreError::ArtiPathUnavailable)?;
        let key = Self::entry_key(&arti_path, item_type);
        let Some(encoded) = self.storage.get(&key).map_err(KvKeystoreError::storage)? else {
            return Ok(None);
        };
        let bytes = data_encoding::BASE64
            .decode(encoded.as_bytes())
            .map_err(KvKeystoreError::decode)?;
        decode_key_from_bytes(item_type, bytes).map(Some)
    }

    #[cfg(feature = "onion-service-cli-extra")]
    fn raw_entry_id(&self, _raw_id: &str) -> Result<RawEntryId> {
        Err(KvKeystoreError::NotSupported {
            action: "raw_entry_id",
        }
        .into())
    }

    fn insert(&self, key: &dyn EncodableItem, key_spec: &dyn KeySpecifier) -> Result<()> {
        let arti_path = key_spec
            .arti_path()
            .map_err(KvKeystoreError::ArtiPathUnavailable)?;
        let item_type = key.as_keystore_item()?.item_type()?;
        let bytes = encode_key_to_bytes(key)?;
        let encoded = data_encoding::BASE64.encode(&bytes);
        let store_key = Self::entry_key(&arti_path, &item_type);
        self.storage
            .set(&store_key, &encoded)
            .map_err(KvKeystoreError::storage)?;
        Ok(())
    }

    fn remove(
        &self,
        key_spec: &dyn KeySpecifier,
        item_type: &KeystoreItemType,
    ) -> Result<Option<()>> {
        let arti_path = key_spec
            .arti_path()
            .map_err(KvKeystoreError::ArtiPathUnavailable)?;
        let key = Self::entry_key(&arti_path, item_type);
        // `KeyValueStore::delete` is idempotent and doesn't report whether the
        // key existed, so probe first to honour the `Keystore::remove` contract
        // (`Ok(None)` when absent, `Ok(Some(()))` when removed).
        if self
            .storage
            .get(&key)
            .map_err(KvKeystoreError::storage)?
            .is_none()
        {
            return Ok(None);
        }
        self.storage
            .delete(&key)
            .map_err(KvKeystoreError::storage)?;
        Ok(Some(()))
    }

    #[cfg(feature = "onion-service-cli-extra")]
    fn remove_unchecked(&self, _entry_id: &RawEntryId) -> Result<()> {
        Err(KvKeystoreError::NotSupported {
            action: "remove_unchecked",
        }
        .into())
    }

    fn list(&self) -> Result<Vec<KeystoreEntryResult<KeystoreEntry>>> {
        let keys = self
            .storage
            .keys(KEYSTORE_PREFIX)
            .map_err(KvKeystoreError::storage)?;
        keys.into_iter()
            .map(|stored_key| -> Result<KeystoreEntryResult<KeystoreEntry>> {
                // We own the `keys:` namespace entirely (every entry is written by
                // `insert`, which always emits a `<valid-arti-path>.<extension>`
                // key), so a malformed entry here means the backing store has been
                // corrupted or written to by a foreign party. Surface that loudly
                // rather than silently dropping keys.
                let entry = stored_key
                    .strip_prefix(KEYSTORE_PREFIX)
                    .ok_or_else(|| KvKeystoreError::malformed(&stored_key))?;
                let (path_str, ext) = entry
                    .rsplit_once('.')
                    .ok_or_else(|| KvKeystoreError::malformed(&stored_key))?;
                let item_type = KeystoreItemType::from(ext);
                let arti_path = ArtiPath::new(path_str.to_string())
                    .map_err(|_| KvKeystoreError::malformed(&stored_key))?;
                let raw_id = RawEntryId::Ephemeral((arti_path.clone(), item_type.clone()));
                Ok(Ok(KeystoreEntry::new(
                    arti_path.into(),
                    item_type,
                    self.id(),
                    raw_id,
                )))
            })
            .collect()
    }
}

/// An error returned by [`KvKeystore`]'s [`Keystore`] implementation.
#[derive(thiserror::Error, Debug, Clone)]
pub(crate) enum KvKeystoreError {
    /// An error that occurred building an [`ArtiPath`] from a [`KeySpecifier`].
    #[error("unable to build ArtiPath from KeySpecifier")]
    ArtiPathUnavailable(#[from] crate::key_specifier::ArtiPathUnavailableError),

    /// An error returned by the backing [`KeyValueStore`].
    #[error("key-value store error: {0}")]
    Storage(Arc<dyn std::error::Error + Send + Sync>),

    /// The stored value was not valid base64.
    #[error("failed to base64-decode stored key data: {0}")]
    Decode(Arc<data_encoding::DecodeError>),

    /// An entry in the backing store had a key we could not parse.
    #[error("malformed keystore entry in backing store: {key}")]
    Malformed {
        /// The unparseable backing-store key.
        key: String,
    },

    /// An unsupported operation.
    #[error("operation not supported: {action}")]
    NotSupported {
        /// The action we were trying to perform.
        action: &'static str,
    },
}

impl KvKeystoreError {
    /// Wrap a [`KeyValueStore`] error.
    fn storage(e: tor_persist::StorageError) -> Self {
        Self::Storage(e.into())
    }

    /// Wrap a base64 decode error.
    fn decode(e: data_encoding::DecodeError) -> Self {
        Self::Decode(Arc::new(e))
    }

    /// Build a [`KvKeystoreError::Malformed`] for the given backing-store key.
    fn malformed(key: &str) -> Self {
        Self::Malformed {
            key: key.to_string(),
        }
    }
}

impl KeystoreError for KvKeystoreError {}

impl HasKind for KvKeystoreError {
    fn kind(&self) -> ErrorKind {
        match self {
            Self::ArtiPathUnavailable(_) => ErrorKind::Other,
            Self::Storage(_) => ErrorKind::KeystoreAccessFailed,
            Self::Decode(_) | Self::Malformed { .. } => ErrorKind::KeystoreCorrupted,
            Self::NotSupported { .. } => ErrorKind::BadApiUsage,
        }
    }
}

impl From<KvKeystoreError> for Error {
    fn from(e: KvKeystoreError) -> Self {
        Error::Keystore(Arc::new(e))
    }
}

#[cfg(test)]
mod tests {
    // @@ begin test lint list maintained by maint/add_warning @@
    #![allow(clippy::bool_assert_comparison)]
    #![allow(clippy::clone_on_copy)]
    #![allow(clippy::dbg_macro)]
    #![allow(clippy::mixed_attributes_style)]
    #![allow(clippy::print_stderr)]
    #![allow(clippy::print_stdout)]
    #![allow(clippy::single_char_pattern)]
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::unchecked_time_subtraction)]
    #![allow(clippy::useless_vec)]
    #![allow(clippy::needless_pass_by_value)]
    //! <!-- @@ end test lint list maintained by maint/add_warning @@ -->

    use std::collections::HashMap;
    use std::pin::Pin;
    use std::sync::Mutex;

    use tor_basic_utils::test_rng::{TestingRng, testing_rng};
    use tor_key_forge::{KeyType, Keygen};
    use tor_llcrypto::pk::ed25519::Ed25519PublicKey;
    use tor_llcrypto::pk::{curve25519, ed25519};
    use tor_llcrypto::rng::FakeEntropicRng;
    use tor_persist::StorageError;

    use super::*;
    use crate::KeyPath;
    use crate::test_utils::TestSpecifier;

    /// A minimal in-memory [`KeyValueStore`] for tests.
    #[derive(Default)]
    struct MemStore {
        /// The backing map.
        data: Mutex<HashMap<String, String>>,
    }

    impl KeyValueStore for MemStore {
        fn get(&self, key: &str) -> std::result::Result<Option<String>, StorageError> {
            Ok(self.data.lock().unwrap().get(key).cloned())
        }

        fn set(&self, key: &str, value: &str) -> std::result::Result<(), StorageError> {
            self.data
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_string());
            Ok(())
        }

        fn delete(&self, key: &str) -> std::result::Result<(), StorageError> {
            self.data.lock().unwrap().remove(key);
            Ok(())
        }

        fn keys(&self, prefix: &str) -> std::result::Result<Vec<String>, StorageError> {
            Ok(self
                .data
                .lock()
                .unwrap()
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect())
        }

        fn try_lock(&self) -> std::result::Result<bool, StorageError> {
            Ok(true)
        }

        fn can_store(&self) -> std::result::Result<bool, StorageError> {
            Ok(true)
        }

        fn unlock(&self) -> std::result::Result<(), StorageError> {
            Ok(())
        }

        fn wait_for_unlock(
            &self,
        ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + Sync + 'static>> {
            // `futures::Future` is a re-export of `core::future::Future`, so this
            // matches the trait signature without depending on the `futures` crate.
            Box::pin(std::future::ready(()))
        }
    }

    fn ed25519_key() -> Box<dyn EncodableItem> {
        let mut rng = testing_rng();
        Box::new(ed25519::Keypair::generate(&mut rng))
    }

    fn ed25519_type() -> KeystoreItemType {
        KeyType::Ed25519Keypair.into()
    }

    fn x25519_key() -> Box<dyn EncodableItem> {
        let mut rng = FakeEntropicRng::<TestingRng>(testing_rng());
        Box::new(curve25519::StaticKeypair::generate(&mut rng).unwrap())
    }

    fn x25519_type() -> KeystoreItemType {
        KeyType::X25519StaticKeypair.into()
    }

    fn spec() -> TestSpecifier {
        TestSpecifier::default()
    }

    #[test]
    fn id() {
        let store = KvKeystore::new("kvstore".to_string(), Arc::new(MemStore::default()));
        assert_eq!(&KeystoreId("kvstore".to_string()), store.id());
    }

    #[test]
    fn insert_contains_get_remove() {
        let store = KvKeystore::new("kvstore".to_string(), Arc::new(MemStore::default()));

        // Empty to begin with.
        assert!(!store.contains(&spec(), &ed25519_type()).unwrap());
        assert!(store.get(&spec(), &ed25519_type()).unwrap().is_none());
        assert!(store.list().unwrap().is_empty());

        // Insert, then it's present and retrievable as the right concrete type.
        store.insert(ed25519_key().as_ref(), &spec()).unwrap();

        assert!(store.contains(&spec(), &ed25519_type()).unwrap());
        let got = store.get(&spec(), &ed25519_type()).unwrap().unwrap();
        assert!(got.downcast::<ed25519::Keypair>().is_ok());
        assert_eq!(store.list().unwrap().len(), 1);

        // Removing it returns Some(()); a second remove returns None.
        assert!(store.remove(&spec(), &ed25519_type()).unwrap().is_some());
        assert!(store.remove(&spec(), &ed25519_type()).unwrap().is_none());
        assert!(!store.contains(&spec(), &ed25519_type()).unwrap());
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn distinct_item_types_do_not_collide() {
        // The same ArtiPath with two different item types must be stored as two
        // separate entries (the store key encodes the item type).
        let store = KvKeystore::new("kvstore".to_string(), Arc::new(MemStore::default()));

        store.insert(ed25519_key().as_ref(), &spec()).unwrap();
        store.insert(x25519_key().as_ref(), &spec()).unwrap();

        assert!(store.contains(&spec(), &ed25519_type()).unwrap());
        assert!(store.contains(&spec(), &x25519_type()).unwrap());
        assert_eq!(store.list().unwrap().len(), 2);

        let ed = store.get(&spec(), &ed25519_type()).unwrap().unwrap();
        assert!(ed.downcast::<ed25519::Keypair>().is_ok());
        let x = store.get(&spec(), &x25519_type()).unwrap().unwrap();
        assert!(x.downcast::<curve25519::StaticKeypair>().is_ok());
    }

    #[test]
    fn list_reconstructs_path_and_type() {
        let store = KvKeystore::new("kvstore".to_string(), Arc::new(MemStore::default()));
        store.insert(ed25519_key().as_ref(), &spec()).unwrap();

        let entries = store.list().unwrap();
        assert_eq!(entries.len(), 1);
        let entry = entries[0].as_ref().unwrap();
        assert_eq!(
            entry.key_path(),
            &KeyPath::from(spec().arti_path().unwrap())
        );
        assert_eq!(entry.key_type(), &ed25519_type());
        assert_eq!(entry.keystore_id(), store.id());
    }

    #[test]
    fn persists_across_instances() {
        // The core of the persistent-HS use case: a key written by one
        // KvKeystore instance is recoverable by a fresh instance sharing the same
        // backing store (e.g. after a page reload), and recovers as the SAME key.
        let backing: Arc<dyn KeyValueStore> = Arc::new(MemStore::default());

        let original_public = {
            let store = KvKeystore::new("kvstore".to_string(), Arc::clone(&backing));
            store.insert(ed25519_key().as_ref(), &spec()).unwrap();
            // Recover the public key from a get on the same instance for comparison.
            downcast_ed25519(store.get(&spec(), &ed25519_type()).unwrap().unwrap()).public_key()
        };

        // A brand-new instance backed by the same store recovers the key.
        let reopened = KvKeystore::new("kvstore".to_string(), Arc::clone(&backing));
        let recovered = downcast_ed25519(reopened.get(&spec(), &ed25519_type()).unwrap().unwrap());
        assert_eq!(recovered.public_key(), original_public);
    }

    /// Downcast an [`ErasedKey`] to an ed25519 keypair, panicking on failure.
    ///
    /// `ErasedKey`'s downcast error is `Box<dyn ItemType>`, which is not `Debug`,
    /// so we can't use `.unwrap()` directly.
    fn downcast_ed25519(key: ErasedKey) -> Box<ed25519::Keypair> {
        let Ok(keypair) = key.downcast::<ed25519::Keypair>() else {
            panic!("failed to downcast key to ed25519::Keypair")
        };
        keypair
    }
}
