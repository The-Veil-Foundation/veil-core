use std::io;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

fn check(status: u32) -> io::Result<()> {
    if status == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(status as i32)) }
}

pub struct FilterSession(HANDLE);

unsafe impl Send for FilterSession {}

impl Drop for FilterSession {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

impl FilterSession {
    pub fn open() -> io::Result<FilterSession> {
        let session = FWPM_SESSION0 { flags: FWPM_SESSION_FLAG_DYNAMIC, ..Default::default() };
        let mut handle: HANDLE = std::ptr::null_mut();
        check(unsafe { FwpmEngineOpen0(std::ptr::null(), 10, std::ptr::null(), &session, &mut handle) })?;
        Ok(FilterSession(handle))
    }

    fn add(&self, name: &str, conditions: &mut [FWPM_FILTER_CONDITION0], set: impl FnOnce(&mut FWPM_FILTER0)) -> io::Result<()> {
        let mut name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let mut filter = FWPM_FILTER0::default();
        filter.displayData.name = name.as_mut_ptr();
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = if conditions.is_empty() { std::ptr::null_mut() } else { conditions.as_mut_ptr() };
        set(&mut filter);
        check(unsafe { FwpmFilterAdd0(self.0, &filter, std::ptr::null_mut(), std::ptr::null_mut()) })
    }

    pub fn block(&self, name: &str, layer: windows_sys::core::GUID, conditions: &mut [FWPM_FILTER_CONDITION0]) -> io::Result<()> {
        let mut weight = u64::MAX;
        self.add(name, conditions, |filter| {
            filter.layerKey = layer;
            filter.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
            filter.action.r#type = FWP_ACTION_BLOCK;
            filter.weight.r#type = FWP_UINT64;
            filter.weight.Anonymous.uint64 = &mut weight;
        })
    }
}

const FIRST: u128 = 0x7f0d_2b61_93c4_4e0a_a5b8_0000_0000_0000;
static ADMITTED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

unsafe fn admit(session: &FilterSession, app: *mut FWP_BYTE_BLOB, mut luid: u64) -> io::Result<()> {
    const NAME: &str = "ryNet tunnel";
    let mut name: Vec<u16> = NAME.encode_utf16().chain(Some(0)).collect();
    let mut layer = FWPM_SUBLAYER0::default();
    let turn = ADMITTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    layer.subLayerKey = windows_sys::core::GUID::from_u128(FIRST + (u128::from(turn) << 32) + u128::from(std::process::id()));
    layer.displayData.name = name.as_mut_ptr();
    layer.weight = u16::MAX;
    unsafe {
        check(FwpmSubLayerAdd0(session.0, &layer, std::ptr::null_mut()))?;
        let mut conditions = [FWPM_FILTER_CONDITION0::default(); 2];
        conditions[0].fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
        conditions[0].matchType = FWP_MATCH_EQUAL;
        conditions[0].conditionValue.r#type = FWP_UINT64;
        conditions[0].conditionValue.Anonymous.uint64 = &mut luid;
        conditions[1].fieldKey = FWPM_CONDITION_ALE_APP_ID;
        conditions[1].matchType = FWP_MATCH_EQUAL;
        conditions[1].conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
        conditions[1].conditionValue.Anonymous.byteBlob = app;
        for key in [FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6] {
            session.add(NAME, &mut conditions, |filter| {
                filter.layerKey = key;
                filter.subLayerKey = layer.subLayerKey;
                filter.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
                filter.action.r#type = FWP_ACTION_PERMIT;
            })?;
        }
    }
    Ok(())
}

pub fn install(exe: &[u16], mut luid: u64) -> io::Result<FilterSession> {
    unsafe {
        let session = FilterSession::open()?;
        let mut app = std::ptr::null_mut();
        check(FwpmGetAppIdFromFileName0(exe.as_ptr(), &mut app))?;
        let result = (|| {
            check(FwpmTransactionBegin0(session.0, 0))?;
            let mut conditions = [FWPM_FILTER_CONDITION0::default(); 4];
            conditions[0].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
            conditions[0].matchType = FWP_MATCH_EQUAL;
            conditions[0].conditionValue.r#type = FWP_UINT16;
            conditions[0].conditionValue.Anonymous.uint16 = 53;
            conditions[1].fieldKey = FWPM_CONDITION_IP_NEXTHOP_INTERFACE;
            conditions[1].matchType = FWP_MATCH_NOT_EQUAL;
            conditions[1].conditionValue.r#type = FWP_UINT64;
            conditions[1].conditionValue.Anonymous.uint64 = &mut luid;
            conditions[2].fieldKey = FWPM_CONDITION_ALE_APP_ID;
            conditions[2].matchType = FWP_MATCH_NOT_EQUAL;
            conditions[2].conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            conditions[2].conditionValue.Anonymous.byteBlob = app;
            conditions[3].fieldKey = FWPM_CONDITION_FLAGS;
            conditions[3].matchType = FWP_MATCH_FLAGS_NONE_SET;
            conditions[3].conditionValue.r#type = FWP_UINT32;
            conditions[3].conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                session.block("ryNet DNS guard", layer, &mut conditions)?;
            }
            check(FwpmTransactionCommit0(session.0))
        })();
        if result.is_ok()
            && let Err(e) = admit(&session, app, luid)
        {
            tracing::warn!("tun: inbound filter: {e}");
        }
        FwpmFreeMemory0((&mut app as *mut *mut FWP_BYTE_BLOB).cast());
        result?;
        Ok(session)
    }
}
