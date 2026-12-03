pub mod handle;
pub mod strings;
pub mod time;
pub mod path;

pub use handle::SafeHandle;

use windows_sys::core::GUID;

/// A helper to format GUIDs nicely for logging and debugging.
pub fn format_guid(guid: &GUID) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7],
    )
}
