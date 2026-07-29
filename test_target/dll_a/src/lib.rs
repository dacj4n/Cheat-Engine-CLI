//! 场景 16 DLL A: 导出同名 health 变量

/// DLL A 的静态健康值
#[no_mangle]
pub static mut DLL_A_HEALTH: i32 = 200;

/// 获取 health 变量地址
#[no_mangle]
pub extern "C" fn get_health() -> *const i32 {
    unsafe { &DLL_A_HEALTH as *const i32 }
}

/// 获取 DLL 名称
#[no_mangle]
pub extern "C" fn get_dll_name() -> *const u8 {
    b"DLL_A\0".as_ptr()
}

/// DLL 入口
#[no_mangle]
pub extern "system" fn DllMain(
    _hinst: *mut std::ffi::c_void,
    reason: u32,
    _reserved: *mut std::ffi::c_void,
) -> i32 {
    match reason {
        1 => {} // DLL_PROCESS_ATTACH
        0 => {} // DLL_PROCESS_DETACH
        _ => {}
    }
    1
}
