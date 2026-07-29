//! 通用工具模块：所有场景程序共享

use std::fs;
use std::process;

/// 从命令行参数获取信息文件路径，默认写到系统临时目录
pub fn get_info_path() -> String {
    std::env::args().nth(1).unwrap_or_else(|| {
        let pid = process::id();
        std::env::temp_dir()
            .join(format!("ce_target_info_{}.txt", pid))
            .display()
            .to_string()
    })
}

/// 写入 PID 和地址信息
pub fn write_info(filename: &str, addresses: &[(&str, usize)]) {
    let pid = process::id();
    let mut lines = vec![pid.to_string()];
    for (name, addr) in addresses {
        lines.push(format!("{}:0x{:X}", name, addr));
    }
    let _ = fs::write(filename, lines.join("\n"));
}

/// 自动使用 CLI 参数中的路径
pub fn write_info_args(addresses: &[(&str, usize)]) {
    let path = get_info_path();
    write_info(&path, addresses);
}
