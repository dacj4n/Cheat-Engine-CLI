# Cheat Engine CLI (`ce`)

> 纯命令行的内存修改工具 — 受 Cheat Engine 启发，用 Rust 构建。

`ce` 将 Cheat Engine 的核心工作流搬到终端：附加进程、扫描内存、定位数值、修改/冻结——全程无需 GUI。

## 功能概览

| 类别 | 能力 |
|------|------|
| **进程** | 枚举进程列表、按名称/PID附加、模块枚举 |
| **扫描** | 精确值、未知初始值、**区间扫描**、增加/减少/变化/不变、**增加N/减少N**、AOB（支持 `??` 通配符）、字符串（ASCII/UTF-16） |
| **注入式扫描** | 注入 DLL 到目标进程，通过管道实现原生速度扫描（无需 ReadProcessMemory） |
| **读写** | i8/u8/i16/u16/i32/u32/i64/u64/f32/f64/bytes/string/ptr |
| **冻结** | 后台守护线程持续写入固定值 |
| **指针扫描** | 多级指针链自动搜索，支持 **保存/断点恢复** |
| **调试器** | 硬件断点（DR0-DR3）、寄存器读写、INT3 软件断点、单步执行 |
| **反汇编** | x86/x64 反汇编（iced-x86，需 `--features iced`） |
| **汇编** | 指令编码为字节码、将汇编写入目标进程 |
| **Auto Assembler** | DSL 解析器：`aobscan`、`alloc`、`label`、`define`、`registersymbol` |
| **代码补丁** | NOP、JMP、asm-write |
| **结构体解析** | 定义基址+偏移 → 实时更新的属性表 |
| **代码追踪** | 查找写入源 — 硬件断点优先 (DR0-DR3)，轮询兜底 |
| **注入** | DLL 注入、Shellcode 注入 |
| **变速** | 时间 API 操控 |
| **CT 表** | 添加/列出/冻结/保存/加载条目 |
| **远程** | ceserver TCP 协议（JSON over TCP） |
| **交互模式** | 带历史记录的 REPL 终端 |
| **输出格式** | JSON、Table、Raw |

## 快速上手

```bash
# 构建
cargo build --features iced       # 含反汇编的完整版
cargo build                        # 基础版

# 进入交互模式
ce -i
```

### 典型 CE 工作流

```bash
# 1. 附加到目标进程
ce attach Tutorial-x86_64

# 2. 第一次扫描（精确值 100）
ce scan exact 100 -t i32

# 3. 在目标中改变数值，然后过滤
ce scan next decreased

# 4. 缩小到唯一地址 → 修改
ce write 0x1A2B3C4D 9999 -t i32

# 5. 冻结
ce freeze 0x1A2B3C4D 9999 -t i32 -b
```

## 完整命令参考

### 进程操作

```bash
ce list                          # 列出所有进程
ce list -n game                  # 按名称过滤

ce attach 1234                   # 按 PID 附加
ce attach game.exe               # 按名称附加

ce info                          # 显示已附加进程信息
ce modules                       # 列出加载的模块
ce modules -n d3d                # 按模块名过滤
```

### 内存扫描

```bash
ce scan exact 100 -t i32                          # 首次扫描（精确值）
ce scan exact 100 -t i32 -r 0x400000..0x500000    # 限定内存区域
ce scan exact 100 -t i32 -m game.dll              # 按模块过滤
ce scan unknown -t f32                             # 未知初始值
ce scan next decreased                             # 过滤：减少的值
ce scan next increased                             # 过滤：增加的值
ce scan next unchanged                             # 过滤：未变化的值
ce scan next between -v 80..100                   # 过滤：区间范围
ce scan next exact -v 90 -t i32                   # 过滤：精确新值
ce scan next increased_by -v 10                   # 过滤：增加了 N
ce scan next decreased_by -v 50                   # 过滤：减少了 N
ce scan aob "48 8B 05 ?? ?? ?? 00"                # AOB 通配符扫描
ce scan aob "48 8B 05 ?? ?? ?? 00" -m game.dll    # AOB 按模块过滤
ce scan string "PlayerOne"                         # ASCII 字符串扫描
ce scan string "玩家" -u                           # UTF-16 字符串扫描
ce scan all 100                                    # 扫描所有数值类型
```

### 读写与冻结

```bash
ce read 0x1A2B3C4D -t i32          # 4 字节有符号整数
ce read 0x1A2B3C4D -t f64          # 8 字节双精度浮点
ce read 0x1A2B3C4D -t bytes -n 16  # 16 字节原始数据
ce read 0x1A2B3C4D -t string -n 32 # 32 字节字符串

ce write 0x1A2B3C4D 9999 -t i32
ce write 0x1A2B3C4D 3.14 -t f32

ce freeze 0x1A2B3C4D 9999 -t i32        # 前台冻结
ce freeze 0x1A2B3C4D 9999 -t i32 -b     # 后台守护冻结
ce freeze 0x1A2B3C4D 9999 -t i32 -i 50  # 50ms 间隔冻结
```

### 注入式扫描器（原生速度）

```bash
cargo build -p ce-scanner --release

ce attach game.exe
ce scanner                           # 注入 DLL 到目标
ce scan exact 100 -t i32             # 通过管道扫描，速度极快
```

### 调试器

```bash
ce breakpoint set 0x401000 -t execute             # 执行断点
ce breakpoint set 0x1A0000 -t write -s 4          # 写入监视（4 字节）
ce breakpoint list                                 # 列出活动断点
ce breakpoint remove 0                             # 按 ID 移除

ce int3 0x401000                    # 软件断点（INT3）
ce restore                          # 恢复所有 INT3
ce step                             # 单步执行
ce registers                        # 读取所有寄存器
ce set-reg RAX 0xDEADBEEF           # 设置寄存器值
```

### 代码补丁（需 `--features iced`）

```bash
ce disasm 0x401000 -n 20            # 反汇编 20 条指令
ce nop 0x401000 5                   # NOP 掉 5 字节
ce jmp 0x401000 0x402000            # 写入 JMP 跳转指令
ce asm "mov eax, 1" "ret"           # 汇编为字节码
ce asm-write 0x401000 "xor eax, eax; ret"
```

### Auto Assembler 脚本

```bash
ce exec hack.aa                     # 运行 .aa 脚本文件
ce exec -e "[ENABLE]\naobscan(hook, 48 8B 05 ?? ?? ?? 00)\n[DISABLE]\n"
```

### 指针扫描

```bash
ce pointer 0x1A2B3C4D               # 默认：深度 3，偏移范围 ±65536
ce pointer 0x1A2B3C4D -d 5 -o 4096  # 深度 5，偏移范围 ±4096
ce pointer 0x1A2B3C4D --save chains.json    # 保存结果供后续恢复
ce pointer 0x --resume chains.json -d 2      # 从保存的链条恢复继续扫描
```

### 结构体解析

```bash
ce dissect add hp 0x1A0000 0x04 i32        # 生命值在基址+0x04
ce dissect add x 0x1A0000 0x08 f32          # X坐标在基址+0x08
ce dissect show                              # 显示实时值表格
ce dissect watch -i 500                      # 每500ms刷新实时表格
ce dissect save hero.json                    # 保存结构体到JSON
ce dissect load hero.json                    # 从JSON加载结构体
ce dissect clear                             # 清空当前结构体
```

### 代码追踪

```bash
ce trace 0x1A2B3C4D                  # 查找写入源（超时 30 秒）
ce trace 0x1A2B3C4D -s 8 -t 10      # 监视 8 字节，超时 10 秒
```

### 注入

```bash
ce inject my_hack.dll                # DLL 注入
ce inject "48 31 C0 C3" -m shellcode # Shellcode 注入
```

### CT 表

```bash
ce ct add "生命" 0x1A2B3C4D -t i32
ce ct add "金币" 0x2B3C4D5E -t i32
ce ct list
ce ct freeze 0                       # 冻结索引 0 的条目
ce ct save table.ct                  # 保存到文件
ce ct load table.ct                  # 从文件加载
ce ct rm 0                           # 移除索引 0 的条目
```

### 变速

```bash
ce speed 0.5     # 半速
ce speed 2.0     # 双倍速度
ce speed 1.0     # 恢复正常
```

### 远程连接

```bash
ce connect 192.168.1.5:52736
ce disconnect
```

### 内存快照对比

```bash
ce compare save 0x1A0000 0x100 path.json          # 保存区域快照
ce compare save 0x1A0000 0x80 --extra 0x200..0x40 path.json  # 多区域
ce compare diff path.json                           # 快照 vs 实时内存
ce compare diff-two snap1.json snap2.json           # 两份快照对比
```

### 输出与会话

```bash
ce attach game -o json               # JSON 格式输出
ce scan exact 100 -t i32 -o table    # 表格格式（默认）
ce reset                              # 重置扫描会话
ce -i                                 # 进入交互 REPL 模式
```

## 架构

```
ce.exe (CLI + REPL)
  ├─ process     — EnumProcesses / OpenProcess
  ├─ memory      — ReadProcessMemory / WriteProcessMemory / 冻结守护
  ├─ scan        — VirtualQueryEx + rayon 并行扫描
  │   └─ scanner_client → ce_scanner.dll（进程内管道，原生速度）
  ├─ autoasm     — Auto Assembler DSL 解析器 + 执行器
  ├─ debugger    — 硬件断点（DR0-DR3）+ 寄存器读写
  ├─ dissect     — 结构体解析（基址+偏移的实时属性表）
  ├─ compare     — 内存快照与对比 (save / live-diff / two-snapshot)
  ├─ speedhack   — 时间 API Hook（占位桩）
  ├─ disasm/asm  — iced-x86（feature: iced）
  ├─ inject      — DLL / Shellcode 注入
  ├─ pointer     — 多级指针链扫描 + 保存/断点恢复
  ├─ remote      — ceserver TCP 客户端（JSON 协议）
  ├─ ctfile      — CT 表持久化
  ├─ trace       — 查找写入某地址的代码
  └─ output      — JSON / Table / Raw 输出格式化
```

## 目录结构

```
src/
  cli/           — 参数解析、命令处理、REPL 交互
  engine/        — 所有引擎模块（进程、内存、扫描等）
  remote/        — ceserver TCP 客户端
  output/        — 输出格式化
crates/
  ce-scanner/    — 可注入式原生速度扫描 DLL
```

## 构建

```bash
cargo build                          # 基础功能
cargo build --features iced          # + 反汇编/汇编/NOP/JMP
cargo build --release                # 优化编译
cargo build -p ce-scanner --release  # 构建扫描器 DLL
```

## 许可

MIT
