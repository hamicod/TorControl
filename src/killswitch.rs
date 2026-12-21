//! Kernel-level fail-closed protection layer owned by TorControl.
//!
//! This is *only* a protection layer, not a routing engine. While the tunnel is logically enabled
//! TorControl opens a WFP engine session with `FWPM_SESSION_FLAG_DYNAMIC` (all objects are
//! in-memory and automatically removed by the OS if TorControl exits) and installs, at
//! `ALE_AUTH_CONNECT_V4/V6`:
//!
//! * a lowest-weight BLOCK filter (default deny),
//! * higher-weight PERMIT filters for the bundled Mihomo process (`ALE_APP_ID`), the TUN adapter
//!   (`IP_LOCAL_INTERFACE`), loopback destinations and DHCP.
//!
//! If Mihomo crashes, the TUN adapter disappears and its LUID permit no longer matches any route;
//! every outbound connection except loopback/DHCP and the (dead) Mihomo process is blocked until
//! the controller restarts the engine or the user disables the tunnel. No persistent firewall rule
//! is created.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0,
    FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0,
    FwpmTransactionBegin0, FwpmTransactionCommit0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
    FWP_ACTION_TYPE, FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_DATA_TYPE,
    FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_UINT8, FWP_VALUE0, FWP_VALUE0_0,
    FWPM_ACTION0, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_FILTER0_0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_IP_LOCAL_INTERFACE,
    FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
};

/// Private sublayer for the kill-switch filters (highest weight so it arbitrates before Windows
/// Firewall / SimpleWall permit filters).
const SUBLAYER_KEY: GUID = GUID::from_u128(0x6f2e9c3a_4b1d_4f8e_9a7c_2d5b8e1f3c4a);
const SUBLAYER_WEIGHT: u16 = 0xFFFF;

const BLOCK_WEIGHT: u64 = 0;
const PERMIT_WEIGHT: u64 = 0x1000;

enum CondValue {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(Box<u64>),
    Blob(*mut FWP_BYTE_BLOB),
    Array16(Box<FWP_BYTE_ARRAY16>),
}

struct Backing {
    _u64s: Vec<Box<u64>>,
    _blobs: Vec<Box<FWP_BYTE_BLOB>>,
    _arrays: Vec<Box<FWP_BYTE_ARRAY16>>,
}

/// Armed dynamic WFP session. Dropping it closes the engine handle; the OS removes every dynamic
/// filter and the private sublayer.
pub struct KillSwitch {
    engine: HANDLE,
    luid: Option<u64>,
    tun_filter_id: Option<u64>,
    tun_filter_id_v6: Option<u64>,
}

// The handle is only used on the controller worker thread.
unsafe impl Send for KillSwitch {}

impl KillSwitch {
    pub fn is_armed(&self) -> bool {
        !self.engine.is_null()
    }

    pub fn tun_luid(&self) -> Option<u64> {
        self.luid
    }

    /// Opens the dynamic WFP session and installs the default-deny filters plus non-TUN permits.
    pub fn arm(mihomo_exe: &Path) -> Result<Self, String> {
        unsafe {
            let session: FWPM_SESSION0 = FWPM_SESSION0 {
                sessionKey: GUID::from_u128(0),
                displayData: FWPM_DISPLAY_DATA0 {
                    name: std::ptr::null_mut(),
                    description: std::ptr::null_mut(),
                },
                flags: FWPM_SESSION_FLAG_DYNAMIC,
                txnWaitTimeoutInMSec: 0,
                processId: 0,
                sid: std::ptr::null_mut(),
                username: std::ptr::null_mut(),
                kernelMode: 0,
            };
            let mut engine: HANDLE = std::ptr::null_mut();
            // RPC_C_AUTHN_WINNT = 10; local engine, no explicit credentials.
            let code = FwpmEngineOpen0(
                std::ptr::null(),
                10,
                std::ptr::null(),
                &session,
                &mut engine,
            );
            if code != ERROR_SUCCESS || engine.is_null() {
                return Err(format!(
                    "could not open WFP engine (error {code}); administrator rights are required"
                ));
            }

            let result = (|| -> Result<(), String> {
                let code = FwpmTransactionBegin0(engine, 0);
                if code != ERROR_SUCCESS {
                    return Err(format!("WFP transaction begin failed (error {code})"));
                }
                let res = Self::populate(engine, mihomo_exe);
                match res {
                    Ok(()) => {
                        let code = FwpmTransactionCommit0(engine);
                        if code != ERROR_SUCCESS {
                            return Err(format!("WFP transaction commit failed (error {code})"));
                        }
                        Ok(())
                    }
                    Err(e) => {
                        let _ = FwpmTransactionAbort0(engine);
                        Err(e)
                    }
                }
            })();

            match result {
                Ok(()) => Ok(Self {
                    engine,
                    luid: None,
                    tun_filter_id: None,
                    tun_filter_id_v6: None,
                }),
                Err(e) => {
                    let _ = FwpmEngineClose0(engine);
                    Err(e)
                }
            }
        }
    }

    /// Adds PERMIT filters for the configured application executable at both ALE_AUTH_CONNECT layers.
    unsafe fn add_app_permit(engine: HANDLE, path: &Path, label: &str) -> Result<(), String> {
        let wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut app_blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let code = FwpmGetAppIdFromFileName0(wide_path.as_ptr(), &mut app_blob);
        if code != ERROR_SUCCESS || app_blob.is_null() {
            return Err(format!(
                "could not resolve the app-id for {} ({label}) in the kill switch (error {code})",
                path.display()
            ));
        }
        let mut result = Ok(());
        for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
            if let Err(e) = Self::add_filter(
                engine,
                layer,
                FWP_ACTION_PERMIT,
                PERMIT_WEIGHT,
                &format!("TorControl kill switch: permit {label}"),
                &[(FWPM_CONDITION_ALE_APP_ID, CondValue::Blob(app_blob))],
            ) {
                result = Err(e);
                break;
            }
        }
        let mut ptr = app_blob as *mut c_void;
        FwpmFreeMemory0(&mut ptr);
        result
    }

    unsafe fn populate(engine: HANDLE, mihomo_exe: &Path) -> Result<(), String> {
        let mut name: Vec<u16> = "TorControl kill switch".encode_utf16().chain(Some(0)).collect();
        let mut desc: Vec<u16> = "Fail-closed protection owned by TorControl"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER_KEY,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: desc.as_mut_ptr(),
            },
            flags: 0,
            providerKey: std::ptr::null_mut(),
            providerData: FWP_BYTE_BLOB {
                size: 0,
                data: std::ptr::null_mut(),
            },
            weight: SUBLAYER_WEIGHT,
        };
        let code = FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut());
        if code != ERROR_SUCCESS {
            return Err(format!("could not add WFP sublayer (error {code})"));
        }

        // Default deny for both address families.
        for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
            Self::add_filter(
                engine,
                layer,
                FWP_ACTION_BLOCK,
                BLOCK_WEIGHT,
                "TorControl kill switch: block all",
                &[],
            )?;
        }

        // Permit the Mihomo process itself (needed for DIRECT/Tor dialing and TUN I/O).
        Self::add_app_permit(engine, mihomo_exe, "Mihomo")?;

        // Permit loopback control/helper traffic (TorControl <-> Mihomo API, Tor/Psiphon
        // localhost SOCKS). IPv4 127.0.0.1 in host order per WFP documentation.
        Self::add_filter(
            engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWP_ACTION_PERMIT,
            PERMIT_WEIGHT,
            "TorControl kill switch: permit loopback v4",
            &[(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                CondValue::U32(0x7F00_0001),
            )],
        )?;
        let mut loopback6 = FWP_BYTE_ARRAY16 {
            byteArray16: [0; 16],
        };
        loopback6.byteArray16[15] = 1;
        Self::add_filter(
            engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWP_ACTION_PERMIT,
            PERMIT_WEIGHT,
            "TorControl kill switch: permit loopback v6",
            &[(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                CondValue::Array16(Box::new(loopback6)),
            )],
        )?;

        // Permit DHCP so a lease renewal never breaks while the tunnel is on.
        Self::add_filter(
            engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWP_ACTION_PERMIT,
            PERMIT_WEIGHT,
            "TorControl kill switch: permit DHCP",
            &[
                (FWPM_CONDITION_IP_PROTOCOL, CondValue::U8(17)),
                (FWPM_CONDITION_IP_LOCAL_PORT, CondValue::U16(68)),
                (FWPM_CONDITION_IP_REMOTE_PORT, CondValue::U16(67)),
            ],
        )?;
        Ok(())
    }

    unsafe fn add_filter(
        engine: HANDLE,
        layer: GUID,
        action: FWP_ACTION_TYPE,
        weight: u64,
        display: &str,
        conditions: &[(GUID, CondValue)],
    ) -> Result<u64, String> {
        let mut backing = Backing {
            _u64s: Vec::new(),
            _blobs: Vec::new(),
            _arrays: Vec::new(),
        };
        let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(conditions.len());
        for (field, value) in conditions {
            let mut cv: FWP_CONDITION_VALUE0 = std::mem::zeroed();
            match value {
                CondValue::U8(v) => {
                    cv.r#type = FWP_UINT8;
                    cv.Anonymous = FWP_CONDITION_VALUE0_0 { uint8: *v };
                }
                CondValue::U16(v) => {
                    cv.r#type = FWP_UINT16;
                    cv.Anonymous = FWP_CONDITION_VALUE0_0 { uint16: *v };
                }
                CondValue::U32(v) => {
                    cv.r#type = FWP_UINT32;
                    cv.Anonymous = FWP_CONDITION_VALUE0_0 { uint32: *v };
                }
                CondValue::U64(v) => {
                    let b = v.clone();
                    let ptr = (&*b) as *const u64 as *mut u64;
                    backing._u64s.push(b);
                    cv.r#type = FWP_UINT64;
                    cv.Anonymous = FWP_CONDITION_VALUE0_0 { uint64: ptr };
                }
                CondValue::Blob(ptr) => {
                    cv.r#type = FWP_BYTE_BLOB_TYPE;
                    cv.Anonymous = FWP_CONDITION_VALUE0_0 { byteBlob: *ptr };
                }
                CondValue::Array16(arr) => {
                    let b = arr.clone();
                    let ptr = (&*b) as *const FWP_BYTE_ARRAY16 as *mut FWP_BYTE_ARRAY16;
                    backing._arrays.push(b);
                    cv.r#type = FWP_BYTE_ARRAY16_TYPE;
                    cv.Anonymous = FWP_CONDITION_VALUE0_0 { byteArray16: ptr };
                }
            }
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: *field,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: cv,
            });
        }

        let mut name_wide: Vec<u16> = display.encode_utf16().chain(Some(0)).collect();
        let mut weight_val = weight;
        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        filter.displayData.name = name_wide.as_mut_ptr();
        filter.displayData.description = std::ptr::null_mut();
        filter.layerKey = layer;
        filter.subLayerKey = SUBLAYER_KEY;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &mut weight_val as *mut u64,
            },
        };
        filter.numFilterConditions = conds.len() as u32;
        filter.filterCondition = if conds.is_empty() {
            std::ptr::null_mut()
        } else {
            conds.as_mut_ptr()
        };
        filter.action = FWPM_ACTION0 {
            r#type: action,
            Anonymous: FM_ZERO_ACTION,
        };
        filter.Anonymous = FWPM_FILTER0_0 { rawContext: 0 };
        let mut id: u64 = 0;
        let code = FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), &mut id);
        if code != ERROR_SUCCESS {
            return Err(format!(
                "could not add WFP filter '{display}' (error {code})"
            ));
        }
        Ok(id)
    }

    /// Arms the TUN interface permit. If a previous TUN filter exists it is replaced atomically
    /// (new filter added first, then old removed) so there is never a window without a TUN permit.
    pub fn set_tun_alias(&mut self, alias: &str) -> Result<u64, String> {
        let luid = luid_for_alias(alias)
            .ok_or_else(|| format!("TUN adapter '{alias}' was not found"))?;
        if self.luid == Some(luid) && self.tun_filter_id.is_some() {
            return Ok(luid);
        }
        let ids = unsafe {
            let mut ids = Vec::new();
            for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                ids.push(Self::add_filter(
                    self.engine,
                    layer,
                    FWP_ACTION_PERMIT,
                    PERMIT_WEIGHT,
                    "TorControl kill switch: permit TUN interface",
                    &[(
                        FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        CondValue::U64(Box::new(luid)),
                    )],
                )?);
            }
            ids
        };
        // Keep only one filter id per family pair in a small vector is unnecessary; store both.
        if let Some(old) = self.tun_filter_id.take() {
            // Old id is the V4 filter; V6 id stored in the second slot below.
            unsafe {
                let _ = FwpmFilterDeleteById0(self.engine, old);
            }
        }
        if let Some(old_v6) = self.tun_filter_id_v6.take() {
            unsafe {
                let _ = FwpmFilterDeleteById0(self.engine, old_v6);
            }
        }
        self.luid = Some(luid);
        self.tun_filter_id = Some(ids[0]);
        self.tun_filter_id_v6 = Some(ids[1]);
        Ok(luid)
    }

    /// Removes the TUN interface permits (used if the engine stops while the kill switch stays
    /// armed during a restart). The default-deny filters remain active.
    pub fn clear_tun(&mut self) {
        if let Some(id) = self.tun_filter_id.take() {
            unsafe {
                let _ = FwpmFilterDeleteById0(self.engine, id);
            }
        }
        if let Some(id) = self.tun_filter_id_v6.take() {
            unsafe {
                let _ = FwpmFilterDeleteById0(self.engine, id);
            }
        }
        self.luid = None;
    }
}

const FM_ZERO_ACTION: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_ACTION0_0 =
    windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_ACTION0_0 {
        filterType: GUID::from_u128(0),
    };

impl Drop for KillSwitch {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            unsafe {
                // Closing a dynamic-session engine removes all filters/sublayer created in it.
                let _ = FwpmEngineClose0(self.engine);
            }
            self.engine = std::ptr::null_mut();
        }
    }
}

/// Resolves an interface alias (e.g. the TUN adapter name) to its LUID, but only when that
/// interface is actually operational (Up). Removed Wintun adapters can leave a "phantom" alias
/// behind whose LUID still resolves with `ConvertInterfaceAliasToLuid` and reports `Down`, so the
/// operational state is checked explicitly.
pub fn luid_for_alias(alias: &str) -> Option<u64> {
    let wide: Vec<u16> = alias.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        let code = ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid);
        if code != ERROR_SUCCESS {
            return None;
        }
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        row.InterfaceLuid = luid;
        if GetIfEntry2(&mut row) != ERROR_SUCCESS {
            return None;
        }
        if row.OperStatus != IfOperStatusUp {
            return None;
        }
        Some(luid.Value)
    }
}

// Keep imported types referenced for documentation/tests even if not all are used directly.
#[allow(dead_code)]
fn _unused_type_checks(_: FWP_DATA_TYPE) {}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "probes local network interfaces"]
    fn probe_alias_resolution() {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2,
        };
        for alias in ["TorControl", "Wi-Fi", "nova-us", "Meta"] {
            let wide: Vec<u16> = alias.encode_utf16().chain(Some(0)).collect();
            unsafe {
                let mut luid: windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH =
                    std::mem::zeroed();
                let c = ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid);
                let mut row: MIB_IF_ROW2 = std::mem::zeroed();
                row.InterfaceLuid = luid;
                let g = if c == ERROR_SUCCESS {
                    GetIfEntry2(&mut row)
                } else {
                    u32::MAX
                };
                println!(
                    "{alias}: conv={c} luid=0x{:x} getif={g} idx={} oper={} admin={} alias_row={:?}",
                    luid.Value,
                    row.InterfaceIndex,
                    row.OperStatus,
                    row.AdminStatus,
                    String::from_utf16_lossy(
                        &row.Alias[..row.Alias.iter().position(|&x| x == 0).unwrap_or(0)]
                    )
                );
            }
        }
    }
}
