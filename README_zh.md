# Cheat Engine CLI (`ce`)

一个参考 Cheat Engine 核心工作流、面向 Windows 的命令行内存扫描与修改工具。

项目正在围绕少量稳定命令进行最终重构。当前基线支持本地进程发现、类型化内存读写、数值/AOB/字符串扫描、分页结果查看、内存转储、x86/x64 反汇编、指令编码，以及 REPL 会话内的 JSON 地址表。已删除的实验子系统不会作为命令暴露。

## 环境要求

- Windows x64 主机
- Rust stable 工具链
- 拥有查询、读取、写入目标进程及执行内存操作的权限

## 构建

```powershell
cargo build --release
target\release\ce.exe --help
```

默认发布构建只产生一个可执行文件，不启动 agent、daemon、注入式扫描器或辅助服务。

可以为当前 shell 生成补全脚本，例如：

```powershell
ce completion powershell > ce.ps1
```

可以在本地生成发布 ZIP 和 SHA-256 校验文件：

```powershell
.\scripts\package-release.ps1
```

压缩包包含 `ce.exe`、中英文 README、许可证、迁移指南和生成的 PowerShell 补全脚本。推送 `vX.Y.Z` 形式的版本标签时，会先执行包含 RustSec 依赖审计的完整发布门禁，再发布相同内容。

安装时将压缩包解压到用户自有目录，把该目录加入 `PATH`；如需命令补全，可在 PowerShell profile 中 dot-source `ce-completion.ps1`。安装过程不创建服务、驱动或后台组件。

## 核心工作流

一次性命令必须显式指定目标：

```powershell
ce ps --name game
ce --process 1234 status
ce --process 1234 modules
ce --process 1234 read 0x7FF612341000 --type i32
ce --process 1234 write 0x7FF612341000 999 --type i32
ce --process 1234 patch nop 0x7FF612341000 --count 5
ce --process 1234 patch list
ce --process 1234 patch restore PATCH_ID
```

需要持续附加、扫描和多轮缩小时使用 REPL：

```text
ce repl 1234
scan exact 100 --type i32
scan next decreased
scan results --offset 0 --limit 20
read 0x7FF612341000 --type i32
write 0x7FF612341000 999 --type i32
freeze start 0x7FF612341000 999 --type i32
freeze list
exit
```

扫描完成默认只输出一行摘要。只有显式执行 `scan results` 才会显示地址，并且结果始终分页。
一次性 freeze 必须显式限制成功 tick 数，例如 `ce --process 1234 freeze start 0x7FF612341000 999 --ticks 100`。
watch 会紧凑输出周期快照，并在达到指定的成功读取次数后停止：

```powershell
ce --process 1234 watch 0x7FF612341000 game.exe+0x1234 --type i32 --interval 500 --count 10
```

`--output json` 输出 JSON Lines（每个快照是一行完整 JSON），`--output raw` 输出带时间戳的 TSV。

地址表使用稳定 ID 和内部 `.cecli.json` 格式，只有显式指定时才读取实时内存：

```text
table add 0x7FF612341000 --type i32 --description Health
table list
table list --live
table set 1 999
table freeze 1 --ticks 100
table import-ct game.CT
table export-ct game-export.CT
```

CT 导入绝不执行 Lua 或 Auto Assembler，所有不支持条目都会明确报告。修改导入表后，如果 opaque CT 内容无法保留，导出必须显式使用 `--allow-lossy`。
一次性命令通过 `--table FILE.cecli.json` 加载条目和 symbols，例如 `ce --process 1234 --table game.cecli.json table set 1 999`。

## 命令

| 命令 | 用途 |
|---|---|
| `ps` | 枚举和筛选进程 |
| `attach`、`detach`、`status` | 管理当前 REPL 目标 |
| `modules` | 查看已加载模块 |
| `read`、`write` | 按类型读取或写入值 |
| `scan exact`、`scan unknown` | 开始数值扫描 |
| `scan aob`、`scan string` | 开始字节模式或文本扫描 |
| `scan next` | 缩小当前结果集 |
| `scan results`、`scan status`、`scan undo`、`scan reset` | 查看、回退或清理扫描状态 |
| `freeze start`、`freeze list`、`freeze stop` | 运行和管理会话所有的数值锁定任务 |
| `watch` | 对一个或多个地址输出有限次数的周期快照 |
| `patch write`、`patch nop`、`patch jump` | 应用经过验证的事务式字节补丁 |
| `patch list`、`patch restore` | 查看或恢复持久化 patch journal |
| `dump`、`disasm`、`asm` | 查看字节并编解码 x86/x64 指令 |
| `table` | 管理稳定地址条目、真实 freeze 任务、`.cecli.json` 和安全 CT 导入导出 |
| `completion` | 生成原生 PowerShell 补全脚本 |
| `repl` | 启动交互会话 |

标量类型包括 `i8`、`u8`、`i16`、`u16`、`i32`、`u32`、`i64`、`u64`、`f32`、`f64` 和 `ptr`；字节与文本操作还可按场景使用 `bytes`、`string` 和 `unicode`。

所有地址参数支持十进制/十六进制字面量、精确模块名、加减、括号和指针解引用，例如 `game.exe+0x1234` 或 `[[game.exe+0x1234]+0x10]`。模块名包含空格或运算符时必须加引号：`"my-game.exe"+0x20`。

输出格式为 `table`、`json` 和 `raw`：

```powershell
ce --output json ps --name game
ce --process 1234 --output raw read 0x7FF612341000 --type i32
```

可使用 `--state-dir PATH` 指定扫描状态和 REPL 历史目录。`--table FILE.cecli.json` 可为一次性命令或 REPL 初始会话加载地址表。

## 产品边界

1.0 明确不包含 debugger/trace、注入、speedhack、Auto Assembler/Lua 执行、自动指针扫描、structure dissect、内核驱动、远程协议和后台 agent。patch 命令只使用持久化、可验证的事务，不分配远程代码，也不注入模块。

当前实施状态见 [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md)，权威架构与完成标准见 [docs/FINAL_REFACTORING_PLAN.md](docs/FINAL_REFACTORING_PLAN.md)。

## 验证

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
```

编译独立 Windows 验证目标并运行真实跨进程 E2E：

```powershell
New-Item -ItemType Directory -Path artifacts -Force | Out-Null
rustc --edition 2021 -C opt-level=2 -C debuginfo=0 tools\validation-target.rs -o artifacts\ce-validation-target.exe
cargo build --release --locked
.\scripts\run-independent-e2e.ps1
```

独立测试覆盖 22 个进程发现、类型化 I/O、地址表达式、扫描、watch、freeze、patch、汇编、补全、错误处理和输出契约场景。生成的 EXE、状态和命令日志保存在 `artifacts/` 下，不进入版本控制。

真实 REPL soak 门槛可通过 `./scripts/run-repl-soak.ps1` 执行，默认持续 30 分钟。当前仓库基线为 178 项 Rust 测试和 22/22 项独立 E2E 全部通过。发布版本前请检查 [MIGRATION.md](MIGRATION.md) 和 [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)。

## 许可证

MIT。仓库内 `docs/cheat-engine` 是用于研究行为的上游源码快照，遵循其自身许可证，不属于本 Rust 实现的 MIT 源码。
