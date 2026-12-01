//! Unlocking encrypted APFS volumes (through `orchardfs_engine::unlock`).

use std::sync::Arc;

use orchardfs_vfs::{BlockDevice, Filesystem};

use crate::core::UnlockError;

/// Open the locked volume `id_suffix` of `device` with `password`.
pub fn open_encrypted(
    device: &Arc<dyn BlockDevice>,
    id_suffix: &str,
    password: &str,
) -> Result<Arc<dyn Filesystem>, UnlockError> {
    orchardfs_engine::unlock(device.clone(), id_suffix, password).map_err(|e| match e {
        orchardfs_engine::UnlockError::WrongPassword => UnlockError::WrongPassword,
        orchardfs_engine::UnlockError::Other(m) => UnlockError::Failed(m),
    })
}
