# Cheat Engine CLI (`ce`)

> English documentation: [README.md](README.md) / 中文文档

[![`ce` 附加到植物大战僵尸](screenshot/ce%20attach%20pvz.png)](screenshot/ce%20attach%20pvz.png)

*示例：`ce` 附加到 `PlantsVsZombies.exe`，在 REPL 中扫描并冻结游戏内阳光值。*

`ce` 是一个面向 Windows 的命令行内存扫描与修改工具，参考 Cheat Engine 最核心的用户态工作流设计。项目目标是让本地、经过授权的进程内存检查和自动化具备少量、稳定、可预测的命令与输出，而不是在终端里机械复制 Cheat Engine 的全部 GUI 功能。

当前发布包版本为 `0.2.0`，由 `v0.2` 标签关闭。当前开发包版本为 `0.3.0`；v0.2 仍是已发布基线，v0.3 扩展了扫描、指针、追踪、结构、恢复和安全注入工作流。

## 功能亮点

- 单一 `ce.exe`：不安装 agent、daemon、服务、注入式 scanner DLL、远程 endpoint 或内核驱动。
- 进程发现、模块/region 查看，以及 exact/unknown/AOB/string 扫描，结果以带 checksum 的 generation 分页保存。
- 类型化读写、多地址 watch/freeze，以及自动多级指针发现与逐级解析。
- 有限 debugger 追踪（INT3、硬件 DR0–DR3、PAGE_GUARD），会话落盘后只读可查。
- 事务式补丁与 code cave，具备线程安全的恢复流程，并执行受限的安全 Auto Assembler 子集。
- 持久地址表、安全的 CT 导入/导出，以及 `table`/`json`/`raw` 输出契约。
- 保守的状态所有权判定、隔离式保留期清理，以及不强制覆盖的中断操作恢复。

## 项目定位

支持的核心路径是：

```text
查找进程
  → 查看模块
  → 扫描或解析地址
  → 缩小并分页查看结果
  → 读取、写入、监控或冻结数值
  → 可选地保存到地址表
  → 可选地应用并恢复经过验证的字节补丁
```

默认构建只产生一个 `ce.exe`。它不会安装或启动 agent、daemon、服务、注入式 scanner DLL、远程 endpoint 或内核驱动。

## 当前成熟度

- 最新完整 workspace 门禁共 252 项 Rust 测试通过，0 failed（其中 library 140 项，另含真实进程、教程和 WOW64 套件）。
- 目前可用的 GUI/教程流程已手动验证到第 9 关。第 9 关真实 Shared Code 条件注入已在重启自动战斗后验证通过，详见 [`docs/TUTORIAL_STEPS_2_9.md`](docs/TUTORIAL_STEPS_2_9.md)。
- 独立 Windows 目标程序的真实跨进程 E2E 为 26/26 通过，包含 writable/executable 扫描属性筛选。
- 官方打包 Tutorial/最后一关游戏进程仍是明确的发布门槛，详见 [`docs/TUTORIAL_STEPS_2_9.md`](docs/TUTORIAL_STEPS_2_9.md)。
- 10,000,000 条 ResultStore 压力测试通过，分页不会把全部结果载入内存。
- 100 次 attach/detach 后 HANDLE 数量回到基线范围。
- 重复 freeze/watch 任务能够取消并 join，不遗留无主线程。
- 30 分钟真实 REPL soak 完成 18,000 次 watch snapshot。
- 真实 CTRL+BREAK 扫描取消以退出码 130 结束，且不发布不完整 generation。
- 本地 fmt、Clippy `-D warnings`、locked release build、打包和 RustSec 审计均通过。

这些证据能够支撑本文声明的核心工作流，但不能证明它兼容所有游戏、受保护进程、反作弊系统、Windows 版本或 32 位目标。

## 环境要求

- Windows x64 主机
- 从源码构建时需要 Rust stable 工具链
- 当前用户拥有目标进程所需的查询、读取、写入或内存保护权限
- 当目标完整性级别更高时，需要以管理员身份运行

仅应对自己拥有或明确获准检查、修改的软件和进程使用本工具。由反作弊、PPL、内核驱动或更高完整性边界保护的进程不在支持范围内。

## 构建、运行和打包

```powershell
cargo build --release --locked
.\target\release\ce.exe --version
.\target\release\ce.exe --help
```

Release 可执行文件位于：

```text
target\release\ce.exe
```

生成 Windows ZIP 和 SHA-256 校验文件：

```powershell
.\scripts\package-release.ps1
```

压缩包包含 `ce.exe`、中英文 README 及其 `screenshot/` 截图、许可证、变更记录、迁移指南和 PowerShell 补全脚本。安装只需要解压到用户自有目录，并按需把目录加入 `PATH`。

单独生成补全脚本：

```powershell
ce completion powershell > ce-completion.ps1
```

## 快速开始

列出或筛选进程：

```powershell
ce ps
ce ps --name game
```

一次性命令必须通过 PID 或无歧义进程名显式选择目标：

```powershell
ce --process 1234 status
ce --process 1234 status --all
ce --process 1234 modules
ce --process 1234 read 0x7FF612341000 --type i32
ce --process 1234 read 0x7FF612341000 --type i32 --radix hex
ce --process 1234 write 0x7FF612341000 999 --type i32
```

需要有状态的 attach、扫描和多轮缩小时使用 REPL：

```text
ce repl 1234
status
status --all
scan exact 100 --type i32
scan next decreased
scan results --offset 0 --limit 20 --radix hex
scan status
read 0x7FF612341000 --type i32 --radix hex
write 0x7FF612341000 999 --type i32
freeze start 0x7FF612341000 999 --type i32
freeze list
freeze stop 1
freeze remove 1
exit
```

status --all 汇总当前目标、扫描匹配数、任务数、地址表条目、活动补丁、启用脚本和可恢复操作。--radix auto|dec|hex|oct|bin 可用于 read、write、watch、scan results、table list 和 freeze list；auto 保持类型默认显示，整数的显式 hex/oct/bin 使用内存中的固定宽度位模式。

`attach` 和 `detach` 只管理当前 REPL 目标。一次性命令不会把附加状态持久化到下一次 CLI 调用，REPL 外应使用全局 `--process TARGET`。

## 地址表达式

所有需要地址的命令共用同一个解析器，支持：

```text
123456
0x7FF612341000
game.exe+0x1234
"my-game.exe"+0x20
(game.exe+0x1000)-0x10
[game.exe+0x1234]
[[game.exe+0x1234]+0x10]
PlayerHealth+0x8
```

- 十进制和十六进制字面量不会产生歧义。
- 模块名精确匹配，大小写不敏感。
- 模块名包含空格或运算符时必须加引号。
- `[...]` 按目标进程 pointer width 解引用指针。
- 支持括号、加法、减法和嵌套解引用。
- 地址表用户 symbol 区分大小写，并检测循环引用。
- symbol 展开深度有限制，避免递归滥用。

## 数值和文本类型

固定宽度标量类型：

```text
i8 u8 i16 u16 i32 u32 i64 u64 f32 f64 ptr
```

在支持 size/count 的命令中还可使用：

```text
bytes string unicode
```

示例：

```powershell
ce --process 1234 read game.exe+0x1234 --type f32
ce --process 1234 read 0x7FF612341000 --type bytes --count 16
ce --process 1234 read 0x7FF612341000 --type string --count 32
ce --process 1234 read 0x7FF612341000 --type unicode --count 16
ce --process 1234 write 0x7FF612341000 65535 --type u16
```

写入会拒绝数值溢出、部分写入和超出 32 位目标地址空间的地址。类型化写入成功后会读取目标值进行验证。

## 内存扫描

### 精确值首次扫描

```powershell
ce --process 1234 scan exact 100 --type i32
ce --process 1234 scan exact 100 --type i32 --region 0x10000000..0x20000000
ce --process 1234 scan exact 100 --type i32 --module game.exe
```

`--region` 与 `--module` 互斥。

### 未知初始值扫描

```powershell
ce --process 1234 scan unknown --type i32
ce --process 1234 scan unknown --type i32 --module game.exe
ce --process 1234 scan unknown --type i32 --region 0x10000000..0x20000000
ce --process 1234 scan unknown --type i32 --writable
ce --process 1234 scan unknown --type i32 --executable
ce --process 1234 scan next changed
ce --process 1234 scan next increased
ce --process 1234 scan next decreased
ce --process 1234 scan next unchanged
```

Unknown Scan 默认枚举所有符合条件的可读用户态区域，也支持与 Exact 相同且互斥的 `--region START..END` 或 `--module MODULE` 范围。`--writable` 和 `--executable` 按 Windows 页保护属性筛选首次扫描区域；两者可同时指定，表示必须同时满足。筛选条件会保存到 scan 状态，并在后续 generation 中保持。

### 比较模式

```powershell
ce --process 1234 scan next exact 80
ce --process 1234 scan next bigger 50
ce --process 1234 scan next smaller 200
ce --process 1234 scan next between 50 --value2 100
ce --process 1234 scan next increased_by 5
ce --process 1234 scan next decreased_by 10
```

可接受的别名包括 `equal/eq`、`greater/gt`、`less/lt`、`bw`、`inc`、`dec`、`diff`、`same/unch`、`incby` 和 `decby`。`between` 包含下界、不包含上界。

### AOB 和字符串扫描

```powershell
ce --process 1234 scan aob 48 8B ?? ?? 89 --module game.exe
ce --process 1234 scan aob DE AD BE EF --region 0x10000000..0x20000000
ce --process 1234 scan string "PlayerHealth" --encoding utf8
ce --process 1234 scan string "生命值" --encoding utf16
ce --process 1234 scan string "PlayerHealth" --module game.exe
ce --process 1234 scan string "PlayerHealth" --writable
ce --process 1234 scan string "PlayerHealth" --executable
```

AOB 使用 `??` 表示整字节通配符。String Scan 支持 `--region START..END` 或 `--module MODULE`，并支持相同的 `--writable`/`--executable` protection 筛选；范围和筛选条件会在首次扫描前解析并保存到 scan 参数。

### 结果和 generation

```powershell
ce --process 1234 scan status
ce --process 1234 scan results --offset 0 --limit 20
ce --process 1234 scan undo
ce --process 1234 scan reset
```

- 扫描完成默认只输出紧凑摘要，不输出成千上万个地址。
- 只有显式执行有界分页的 `scan results` 才显示地址。
- 扫描结果以带 checksum 的 generation 形式落盘。
- 长时间首次扫描只在交互式 stderr 显示节流进度；JSON/raw stdout 保持机器可解析。
- 新 generation 原子发布；取消后上一代仍可使用。
- `scan undo` 回退到上一已提交 generation。
- `scan reset` 清理 active scan，并在 table/JSON/raw 模式返回稳定确认。
- 不完整首次扫描不能继续 next scan。
- 持久化扫描绑定 PID、creation time、规范化映像路径、架构和 pointer width。

## Pointer Map

构建从 pointer value 到其存储位置的不可变反向索引：

```powershell
ce --process 1234 pointer map create
ce --process 1234 pointer map create --alignment 4
ce pointer map list
ce pointer map show PMAP_ID
ce pointer scan PMAP_ID 0x7FF600001234 --depth 5 --max-offset 0x1000
ce pointer results PSCAN_ID --offset 0 --limit 100
ce pointer status PSCAN_ID
ce --process 5678 pointer rescan PSCAN_ID 0x7FF700004321
ce pointer compare PSCAN_ID RESCAN_ID --minimum 2 --limit 100
```

`pointer map create` 对目标可读 region 做一次枚举；x86/WOW64 解码 4 字节 pointer，x64 解码 8 字节 pointer，并只保留指向目标可读 region 的值。候选位置默认按目标 pointer width 对齐，也可显式指定 1 到 4096 之间的二次幂 alignment。

记录按 `(pointer value, storage location)` 在有界内存 run 中做外部排序，再以有界文件 fan-in 归并、计算 checksum，最后通过一次目录 rename 发布。读取错误、partial read、磁盘错误或 Ctrl+C 都会清理临时 build，绝不会发布 partial map。`list` 只检查 manifest 和数据长度，避免为大型文件做全量 hash；`show` 会完整验证排序、entry count 和 checksum。已发布 map 作为 released 项进入 `state list`，retention-aware `state prune` 会把整个目录隔离到 `pruned/pointer-maps`。

`pointer resolve BASE --offsets O1,O2,...` 用于诊断已知多级链，会逐级打印 location、读出的 pointer、offset 和 next；offset 必须按“根指针到最终字段”的顺序填写。`pointer scan` 从目标地址开始，在完整校验过的 map 上离线反向遍历；目标可以是数字地址，也可以在已附加进程时使用 `game.exe+0x1234` 这样的地址表达式。它支持 1–8 层深度、有界正 offset 或显式开启的负 offset、额外的 location alignment 过滤、大小写不敏感的精确 module allow/deny，以及明确的 node/result 预算。根必须是采集时由 module 拥有的存储位置。链按深度、offset 绝对值总成本、module、root offset 和各层 offset 稳定排序，再原子发布到 `pointer-scans`；预算超限或 Ctrl+C 都不会发布结果。

`pointer find TARGET` 把 map 创建（或 `--map ID` 复用）、反向遍历、module 根过滤、路径排序和可复制表达式生成封装成一个 REPL/CLI 子命令；`pointer auto` 是别名。可用 `--depth`、`--max-offset`、`--module` 和 `--limit` 控制搜索。它不会写入目标进程，超预算时也不会发布不完整扫描。

对于常见的四级指针教程流程，可以先执行 `pointer find TARGET --depth 4 --max-offset 0x100 --module game.exe --limit 20`，再把排序后的表达式用于 `read`、`table add --pointer --offsets ...` 或 `freeze start`。已知链路可用 `pointer resolve BASE --offsets O1,O2,...` 逐级查看。两者都是只读诊断命令，不修改目标内存。

`pointer results` 会先完整校验结果集，再返回有界稳定分页；`pointer status` 执行相同的完整 checksum 和排序校验，但不返回路径。`pointer rescan` 在已 attach 的新进程中重新定位每个 module root，按目标 pointer width 逐层解析，只把精确命中新目标地址的链原子发布为新 generation。新结果保留 parent ID 和 origin identity，同时记录当前 PID/creation time、淘汰数、generation 以及累计 survival/validation 次数；架构或可执行映像变化会被拒绝。

`pointer compare` 会完整校验 2–64 份结果 generation，按 module identity、module offset 和各层 offset 归一化，再按出现次数、累计存活、深度和 offset 成本排序并返回有界分页。总 path 预算限制内存，`--minimum` 指定最低样本出现次数。结果 generation 作为 released 项进入 `state list`，`state prune` 会把整个目录隔离到 `pruned/pointer-scans`。

真实 x64 与 i686/WOW64 自动化 Tutorial Step 8 门槛现已关闭：四层 module-root 链可跨新 PID/creation time 存活，并继续通过同一新进程中的第二次 relocation。本能力不包含分布式 pointer scanning 或 CE `.ptr`/`.scandata` 文件互操作。

### Structure 快照与比较

```powershell
ce inspect structure define Actor --size 32 --field team@0:u32 --field health@4:i32 --field name@16:utf8[16]
ce --process 1234 inspect structure snapshot create STRUCT_ID 0x100000 0x200000 0x300000
ce --process 1234 inspect structure snapshot from-trace STRUCT_ID TRACE_ID --max-instances 64
ce inspect structure shared-code-template 0x401000 --expected "83 29 01 90 90" --field-offset 20 --match-value 1 --register rbx
ce inspect structure compare SNAPSHOT_ID --filter different
ce inspect structure compare BEFORE_ID AFTER_ID --filter changed --auto-guess --guess-limit 64
ce inspect structure snapshot show SNAPSHOT_ID
```

定义是不可变、带版本的记录，支持整数、浮点、pointer、定长 bytes、UTF-8/UTF-16 与嵌套 structure 字段。快照会原子捕获 1–256 个实例，保存精确 target identity、固定 stride 和带 checksum 的数据。离线比较支持 `all`、`same`、`different` 与跨快照 `changed`；有界 auto-guess 只报告对齐的整数/浮点/pointer 候选，不修改定义。快照读取必须完整成功，取消或 partial read 不发布任何记录。快照以 released 项进入 `state list`，保留期清理会隔离整个目录。真实 x64 与 i686/WOW64 目标已覆盖对象区分和 changed 字段发现。`snapshot from-trace` 会从已持久化的 writes/accesses trace 导入去重后的 effective address，并检查当前 attached target identity；execute trace 会被拒绝，实例数量有界。`shared-code-template` 生成带 assert 的有界 code-cave 脚本，可交给受限 AA checker/enable 流程执行，同时警告原始字节必须是完整指令边界。只读 AA checker 现在能校验有界的 `cmp dword ptr [BASE+DISP],IMM` 与本地条件跳转引用；code cave 会在发布前解析本地分支位移，同时保持 assert、4091 字节 payload 和精确恢复门槛。

## Watch 和 Freeze

对一个或多个地址输出有限次数的周期快照：

```powershell
ce --process 1234 watch 0x7FF612341000 game.exe+0x1234 `
  --type i32 --interval 500 --count 10
```

一次性 freeze 也必须显式限制成功 tick 数：

```powershell
ce --process 1234 freeze start 0x7FF612341000 999 `
  --type i32 --interval 100 --ticks 100
```

REPL 内的 freeze 可以持续运行到用户停止：

```text
freeze start game.exe+0x1234 999 --type i32
freeze list
freeze stop 1
freeze remove 1
```

任务由 Session 拥有。stop、detach、reattach、目标退出、Ctrl+C、REPL EOF 和进程析构都会取消并 join 所属任务。连续三次 I/O 失败后任务进入 `failed`，不会无限刷错。

`table remove` 只删除地址表条目；独立 freeze/watch 任务在 stop 后仍会保留历史，便于查看。需要显式执行 `freeze remove TASK_ID` 清理历史；运行中的任务必须先 stop。

## 有限 Debugger 追踪

无需手工管理 debugger 状态即可捕获某条指令地址的执行：

```powershell
ce --process 1234 trace execute game.exe+0x1234 --count 3 --timeout 10000
ce --process 1234 --output json trace execute 0x7FF612341000 --count 1
ce --process 1234 trace writes game.exe+0x4560 --size 4 --count 3 --timeout 10000
ce --process 1234 trace accesses game.exe+0x4560 --size 4 --count 3 --timeout 10000
ce --process 1234 trace writes game.exe+0x4561 --size 64 --backend guard --count 3
ce trace list --kind writes --pid 1234 --offset 0 --limit 20
ce trace show TRACE_ID --thread 4321 --module game.exe --instruction "mov" --offset 0 --limit 100
ce trace show TRACE_ID --unique-instruction
ce trace merge TRACE_ID_1 TRACE_ID_2 TRACE_ID_3 TRACE_ID_4
```

`trace execute` 会自动附加 debugger、消费启动事件、拥有并恢复 INT3 断点、捕获有限次数的命中，然后自动 detach。每个新命中包含序号、相对耗时毫秒数、线程 ID、指令地址、所属模块 identity/offset，以及统一格式的 x86/x64 通用寄存器上下文。

`trace writes` 回答“谁写入了这个地址”，`trace accesses` 同时捕获读和写。默认 `--backend hardware` 在每个可用目标线程的空闲 DR0–DR3 槽安装数据断点、同步新建线程、把命中归因到解码后的真实指令，并且只恢复自己占用的槽。硬件大小支持 1、2、4 字节以及 x64 的 8 字节；地址必须自然对齐，槽已占用时明确失败。

显式 `--backend guard` 不占用 DR 槽，支持 1 字节到 1 MiB 的非对齐范围。它拥有所有相交页面的原始 protection，处理 page-guard exception，为一条指令设置并恢复 x86/WOW64/x64 Trap Flag，在恢复已成功暂停的 peer thread 前重装 guard，并在正常完成、超时或 Ctrl+C 时恢复精确原始 protection。PAGE_GUARD 是页粒度：共享页上的无关访问也会被单步，可能显著降低目标性能。Windows 可能拒绝暂停正在退出的线程，因此 peer suspension 只能 best-effort，这类线程的并发访问可能漏记。程序绝不会静默选择 guard 模式。

每个成功解析的数据命中包含匹配内存操作数的有效地址、访问宽度/类型、位移、base/index 寄存器值、模块 identity 和统一寄存器上下文。持久结果及 `trace list/show` summary 会标明所选 backend。

debugger 清理成功后，每个正常完成、超时或目标退出的 trace 都会原子发布为不可变 schema-v1 session，捕获输出包含对应 `trace_id`。journal 保存精确 target identity 与全部有界 hit context。`trace list` 和 `trace show TRACE_ID` 无需目标进程且严格只读。启动/捕获失败、Ctrl+C、清理失败或持久化失败都不会发布半份 JSON；损坏记录会使列表失败而不是被跳过。

`trace list` 提供有界 offset/limit 分页，并可按 trace kind 或持久化 target PID 过滤。`trace show` 对 hit 分页，并可按线程 ID、模块名称/路径、指令地址或反汇编文本的大小写无关子串过滤。`--unique-instruction` 会在分页前按 instruction address 仅保留第一次匹配。JSON 明确报告 total、filtered、returned、has-more 和 next-offset。持久 trace 会作为 released 项进入 `state list`；达到保留期后，`state prune` 会把它移动到 `pruned/traces`。没有新增 module/context/backend/warning 字段的旧 schema-v1 journal 仍可读取。

`trace merge` 接受两个或更多属于同一 target identity 的 `writes`（或 `accesses`）trace ID，只保留每条 trace 都出现的 instruction address，并汇总反汇编文本、模块、有效地址、基址寄存器、位移和线程。这会自动完成第 9 关“多个生命地址 → 共同 writer”的求交集步骤，但不会猜测阵营字段，也不会修改目标。

table 输出为紧凑摘要和命中表，JSON 只输出一个 command-result 对象。raw 的执行命中格式为 `地址<TAB>线程ID`，数据命中会增加第三列解码指令。超时属于正常有限结果：命令成功返回 `timed_out=true` 及部分命中。Ctrl+C 返回退出码 130，但仍会恢复 INT3/DR 状态并 detach。命中数上限为 10,000，超时上限为一小时。

访问上下文可以完成经典 Tutorial Step 6 指针工作流，无需增加特殊底层命令：

```powershell
ce --process 1234 --output json trace accesses 0xDYNAMIC_VALUE --size 4
ce --process 1234 scan exact 0xBASE_REGISTER_VALUE --type ptr --module game.exe
ce --process 1234 scan results
ce --process 1234 freeze start "[game.exe+0xPOINTER_SLOT]" 5000 --type i32 --ticks 100
```

base/index 值描述解码后的地址计算，它们只是候选信息，并不保证每个寄存器都是稳定指针。适合时应把指针值扫描限制到主模块、验证解引用结果，再把同一个表达式用于 read/write/watch/freeze 或地址表。Freeze 每个 tick 都重新解析表达式，因此 pointee 迁移后仍会跟随新地址。

## Dump、汇编和反汇编

```powershell
ce --process 1234 dump game.exe+0x1000 --count 256
ce --process 1234 disasm game.exe+0x1000 --count 20
ce --output json asm "mov eax, 42" "push r8" --bitness 64 --ip 0x1000
```

汇编和反汇编统一使用 `iced-x86`。汇编器有意只公开有限的 Intel 语法子集；遇到不支持的指令会让整个操作失败，不会输出半截机器码。当前子集包含浮点教程 writer 所需的标量 SSE 指令（`movss`/`movsd`、`addss`/`subss`/`mulss`/`maxss`、`addsd`/`subsd`、`comiss`/`ucomiss`）。

## 事务式字节补丁

```powershell
ce --process 1234 patch write game.exe+0x1000 90 90 90
ce --process 1234 patch write game.exe+0x1000 90 90 90 --expect 8B 45 08
ce --process 1234 patch nop game.exe+0x1000
ce --process 1234 patch nop game.exe+0x1000 --instructions 2
ce --process 1234 patch nop game.exe+0x1000 --count 5
ce --process 1234 patch jump game.exe+0x1000 game.exe+0x2000 --overwrite 5
ce --process 1234 patch inject game.exe+0x1000 83 01 02 --overwrite 5
ce --process 1234 patch inject game.exe+0x1000 50 58 --overwrite 5 --preserve-original
ce --process 1234 patch inject-asm game.exe+0x1000 "add dword ptr [rcx],2" --overwrite 5
ce --process 1234 patch inject-asm game.exe+0x1000 "add dword ptr [rcx],2" --overwrite 5 --expect 83 01 01
ce --process 1234 patch list
ce --process 1234 patch restore PATCH_ID
```

Patch 操作会：

- 把原字节和替换字节写入持久化 journal；
- 验证目标范围和当前字节；
- 通过重复稳定快照暂停每个实时目标线程，并且只恢复本命令拥有的 suspend count 增量；
- 分别记录每个受影响页面的原保护属性；
- 仅在写入期间把页面改为可写；
- 验证写入并刷新指令缓存；
- 恢复页面保护；
- 失败时尝试回滚；
- 拒绝陈旧目标身份和 restore conflict，除非显式 force。

`patch nop ADDRESS` 默认替换一条完整解码指令；`--instructions N` 替换 N 条完整指令。兼容保留的 `--count N` 字节形式只有在终点恰好处于指令边界时才会执行，`patch jump --overwrite N` 也遵守同一规则，从而避免意外写出半条指令。

Windows backend 的 apply、apply 失败回滚、restore 和 restore 失败回滚都会在所有实时目标线程停止期间完成。线程发现会重复到快照稳定，保留已有 suspend count，遇到不可访问的实时线程会拒绝不安全写入，并按逆序恢复。本身不提供线程能力的 backend 仍保留内存事务契约，但不宣称具备 stop-the-world 保证。

`patch jump` 只生成可以直接编码的相对跳转并填充 NOP。`patch inject` 接收显式机器码 payload，在相对跳转可达范围内分配私有读写 cave，写入并校验后改成执行/只读，重定向完整源指令并追加回跳。`--preserve-original` 会让 iced-x86 在 payload 后安全重定位被覆盖的原指令；不指定时由 payload 替代原逻辑。

`patch inject-asm` 为上述流程增加有限的 Intel 语法入口：它先按目标进程的 32/64 位模式组装带引号的指令，再复用同一个可恢复 code cave、暂停世界、journal 和 restore 流程。当前只支持显式的小型指令子集，并不是完整 Auto Assembler/Lua 解释器；被组装 payload 中的相对跳转不会自动按 cave 地址重定位，复杂跳转应改用原始字节或 `script check`/脚本流程。`--expect` 可将注入绑定到指定入口字节，断言不匹配时不会创建新的 journal。

`patch write --expect BYTES` 会在暂停目标并创建 journal 前再次确认入口字节，适合把 `disasm`/`asm` 得到的结果绑定到特定程序版本；断言失败不会产生新的 patch owner。

入口字节与 cave 分配共用同一份持久 journal。restore 会停止目标、先恢复入口、确认所有暂停线程的 instruction pointer 均已离开 cave，之后才释放内存。如果线程仍在退出 cave，restore 会保留并继续跟踪该分配，要求稍后重试，不会在线程脚下释放可执行内存。当前 payload 有意采用明确的原始字节；`patch inject` 不解析 Auto Assembler 脚本，也不创建远程线程或注入 DLL。

patch repository 会跨 CLI 进程独占管理每个 active entry range 和 code-cave allocation。重叠的 patch transaction 会在 repository lock 内、且在新 patch journal、allocation 或写入产生前被拒绝。已恢复和完整回滚的记录会释放范围；prepared、applied 与 unknown 记录会持续持有所有权，直到显式恢复。

自动化 Step 7 门槛现在同时运行 x64 和真实 i686 目标。x64 CLI 通过 WOW64 路径捕获 32 位 context，处理 Windows 专用的 WX86 breakpoint/single-step 异常码，完成软件执行追踪、硬件写入追踪、32 位 code cave 注入、入口恢复，并验证 RX allocation 已被释放。

`script check FILE --bitness 32|64` 最多读取 1 MiB UTF-8，要求唯一且有序的 `[ENABLE]`/`[DISABLE]`，生成可完整输出为 JSON 的 AST 计划，检查 allocation 和已注册 symbol 的清理所有权，并汇编每条被接受的指令。parser 识别 `alloc`/`globalalloc`/`dealloc`、label/define、assert、AOB scan 声明、register/unregister symbol、`db`/`dw`/`dd`/`dq`、局部标签条件跳转和整数/SSE 指令子集。未知语法、Lua/预处理 directive、畸形注释、部分计划和不对称所有权会让整份文件失败。

`script enable FILE` 当前执行两种刻意收窄的事务。第一种是单个带 assert 的等宽 data replacement；第二种是下面这个 canonical code-cave 形态（名称和地址可以替换）：

```text
[ENABLE]
alloc(newmem,4096,0x140001000)
assert(0x140001000,83 29 01 90 90)
newmem:
add dword ptr [rcx],1
add dword ptr [rcx],1
0x140001000:
jmp newmem
[DISABLE]
0x140001000:
db 0x83,0x29,0x01,0x90,0x90
dealloc(newmem)
```

code-cave 形式只允许一次 4096-byte near allocation、一个 payload、一个入口、完全匹配的恢复字节，并要求 assert 覆盖至少五个完整指令字节。payload 可以包含 1–64 条原始 `db`/`dw`/`dd`/`dq`、有限的整数/SSE 指令以及指向局部 label 的 `jmp`/`je`/`jne`，合计不超过 4091 bytes；共享 injection engine 会自动追加 return jump。覆盖字节仍按原样复制，RIP-relative 或相对控制流必须先走 relocation 流程，不能直接写成 raw `db`。两种形式都会在目标停止后再次核验 assert，持久化关联 patch journal 的类型化 script instance，且 `script disable ID` 可恢复、幂等。通用 allocation、多入口和多地址脚本仍然只可 check，并会在任何目标修改前被拒绝。

只读模板菜单对应常见 CE Auto Assembler 工作流：

```powershell
ce script template code-injection 0x401000 --expected "83 29 01 90 90"
ce script template api-hook 0x401000 --replacement 0x402000 --bitness 64 --calling-convention win64
ce script template code-relocation 0x401000 --expected "48 8B 41 08 90"
ce script template call-lua "print('review me')"
ce script template aob-injection game.exe "48 8B 41 08 48 85 C0" --symbol INJECT
ce script template full-injection 0x401000 --expected "83 29 01 90 90"
ce script template ct-framework
```

模板只输出脚本（`--output raw` 可直接保存），不会附加、分配、加载 Lua 或修改目标。Code Injection、API Hook、Code Relocation、AOB Injection、Full Injection 和 CT Framework 默认都是草稿，必须人工确认 ABI、指令边界、重定位和恢复字节。

同一个 canonical cave 还可以在最前面使用一次 `aobscanmodule(INJECT,MODULE,PATTERN)`，并以 `INJECT` 替换入口地址。只有指定的已加载模块唯一、全部可读扫描区间完整、且 pattern 恰好命中一次时才允许执行。零匹配或多匹配会在 script journal、allocation 和写入产生前失败；目标暂停后的 assert 仍会在 allocation 前再次核验解析出的字节。全进程 `aobscan`、AOB 地址运算和 AOB 驱动的多写入计划仍然只可 check。

`script enable` 在发布 prepared script instance 前还会用同一个 ownership repository 预检解析范围；patch transaction 会在原子执行时再次检查，因此并发 CLI 进程无法绕过。普通冲突不会增加 script 或 patch journal 数量，也不会扰动已经启用的 owner。

这个 AOB 形式还可以在 `[ENABLE]` 最后加入 `registersymbol(INJECT)`，并在 `[DISABLE]` 最前面加入匹配的 `unregistersymbol(INJECT)`。symbol 持久化在类型化 script instance 中，绑定精确 target identity；只有实例处于 enabled 时，后续独立 CLI 进程才能以不区分大小写的方式解析它，disable 提交后立即停止解析。Prepared 和 unknown 实例会保留名称所有权但不公开解析；disabled 和完整回滚实例会释放名称。与其他 script owner、当前已加载的 address-table symbol 或已加载模块重名时，会在目标修改前拒绝。多 symbol 和 allocation-address symbol 仍然只可 check。

## 地址表和 Cheat Engine CT

内部地址表使用稳定的 `.cecli.json` 格式：

```text
table add game.exe+0x1234 --type i32 --description Health
table add [[game.exe+0x2000]+0x18] --type f32 --description Speed
table add game.exe+0x2000 --pointer --offsets 0x18 --type f32 --description Speed
table add game.exe+0x3000 --pointer --offsets 0,0x20 --type i32 --description HealthPtr
table list
table list --live
table set 1 999
table freeze 1 --ticks 100
table save game.cecli.json
```

`table add --pointer BASE --offsets ...` 是可迁移地址表达式的易用封装。offset 会按遍历顺序应用，生成的表达式会在每次 read、write、watch 或 freeze tick 重新解析；支持带符号 offset。显式表达式形式（例如 `[[game.exe+0x2000]+0x18]`）仍然支持脚本和导入表。

`table list --live` 现在会额外显示 Frozen、Task ID、Task State 和 Last Error，用于确认地址表冻结是否仍由当前 REPL 任务持有。任务属于当前 session，退出 REPL 或显式 `table unfreeze ID` 后会停止。

Symbol 可以被地址表条目和普通地址表达式共同使用：

```text
table symbol set PlayerBase game.exe+0x123456
table symbol list
table symbol remove PlayerBase
```

一次性命令加载地址表：

```powershell
ce --process 1234 --table game.cecli.json table set 1 999
```

CT 导入导出是安全适配器，不是完整 CE 执行兼容层：

```text
table import-ct game.CT
table import-ct game.CT --strict
table export-ct game-export.CT
table export-ct game-export.CT --allow-lossy
```

- XML 解析拒绝 DTD、ENTITY、外部解析和验证。
- 支持基础标量、pointer、string、byte array、pointer offset、group 和简单 user symbol。
- Lua 和 Auto Assembler 永不执行。
- 不支持的条目始终明确报告。
- `--strict` 在存在 unsupported 时拒绝整个导入。
- 未修改的导入 CT 可保存 opaque 原文，实现无损回写。
- 修改表后如果 opaque 内容无法保留，导出必须显式使用 `--allow-lossy`。

## 输出契约

全局输出格式：

```powershell
ce --output table ps --name game
ce --output json ps --name game
ce --output raw read 0x7FF612341000 --process 1234 --type i32
```

- `table`：紧凑的人类可读表格和摘要。
- `json`：有限命令输出一个带版本的 command envelope。
- `raw`：适合 shell 管道的稳定单值或 TSV。
- Watch 的 JSON 模式使用 JSON Lines，每个 snapshot 是一行完整 JSON。
- 错误只进入 stderr；成功数据只进入 stdout。
- 扫描结果不会因为显示上限而静默截断落盘结果。

JSON 成功 envelope：

```json
{
  "schema_version": 1,
  "command": "memory.read",
  "ok": true,
  "data": {},
  "warnings": []
}
```

稳定退出码分类：

| 退出码 | 含义 |
|---:|---|
| `0` | 成功 |
| `2` | 参数、解析或其他用户输入错误 |
| `3` | 没有 active target、目标退出或身份错误 |
| `4` | Win32 进程或内存访问失败 |
| `5` | 进程、symbol、结果或扫描状态不存在 |
| `6` | 模式冲突、陈旧状态、patch conflict 或生命周期不支持 |
| `7` | 部分内存操作 |
| `10` | 内部不变量失败 |
| `130` | 被 Ctrl+C / CTRL+BREAK 取消 |

## 持久化状态

状态根目录优先级：

1. 当前命令的全局 `--state-dir PATH`；
2. `CE_STATE_DIR` 环境变量；
3. `%LOCALAPPDATA%\ce-cli`；
4. `LOCALAPPDATA` 不存在时使用 `.ce-cli`。

状态目录保存 scan generation、active pointer、checksum、patch/script journal、不可变 trace session、pointer map、pointer traversal 结果、structure 定义/快照、隔离状态和 REPL history。自动化和隔离测试应使用专用 `--state-dir`。不要手工编辑 manifest 或 journal。

`ce state list` 无需目标进程即可校验并汇总 patch 与 script journal。它以保守规则报告 `active`、`released` 或 `uncertain` 所有权；只有存在完全匹配的 active target identity 时才标记 `current`，存在不匹配目标时标记 `stale`，否则标记 `detached`。查看过程不会恢复 prepared 记录、删除临时文件、创建状态根目录或重写 journal；任何损坏 journal 都会使 inventory 明确失败，而不是被静默跳过。

`recover list` 与 `recover show DOMAIN ID` 同样只读。`recover apply DOMAIN ID` 要求完全匹配的在线 target identity，并且绝不会强制覆盖冲突字节。中断的 patch 通过事务 journal 恢复；中断的 script 会恢复已关联 patch、保守推断 script 提交窗口中唯一且无人引用的 patch，或确认原始字节仍存在。所有权不唯一时计划标记为 `manual_review` 并拒绝自动执行。`patch list` 与 `script list` 不再隐式恢复。

`state prune` 默认只预览，并采用 30 天保留期。只有 released patch/script journal、早于 cutoff 的不可变 trace session、完整 pointer map/traversal 和不可变 structure snapshot 才有资格；active、prepared 和 unknown 所有权永不清理，仍被任何保留 script 引用的 patch 也会被阻止。`state prune --apply` 不会永久删除记录，而是把每项原子移动到当前状态根目录的 `pruned/` 对应隔离区，structure snapshot 使用 `pruned/structure-snapshots`；structure definition 不参加保留期清理。目标冲突会在移动前拒绝整个批次，普通移动失败会回滚此前移动。目前尚不公开永久 purge 和受支持的隔离区恢复命令。

```powershell
ce --state-dir .\state state list
ce --output json --state-dir .\state state list
ce --state-dir .\state recover list
ce --state-dir .\state recover show patch PATCH_ID
ce --process 1234 --state-dir .\state recover apply patch PATCH_ID
ce --state-dir .\state state prune
ce --state-dir .\state state prune --older-than-days 90 --apply
```

## 命令速查

| 命令 | 用途 |
|---|---|
| `ps` | 枚举和筛选进程 |
| `attach`、`detach`、`status` | 管理和查看当前 REPL 目标 |
| `modules` | 查看已加载模块 |
| `read`、`write` | 按类型读取或写入值 |
| `scan exact`、`scan unknown` | 开始数值扫描 |
| `scan aob`、`scan string` | 开始字节模式或文本扫描 |
| `scan next` | 缩小当前 generation |
| `scan results`、`scan status`、`scan undo`、`scan reset` | 查看或管理扫描状态 |
| `watch` | 输出有限次数的周期快照 |
| `trace execute` | 捕获有限次数的指令执行断点命中 |
| `trace writes`、`trace accesses` | 定位写入或访问指定地址的指令 |
| `trace list`、`trace show`、`trace merge` | 列出、重放并合并持久 trace session 的共同 writer |
| `pointer map create`、`pointer map list`、`pointer map show` | 创建和查看持久反向指针 map |
| `pointer find`/`pointer auto`、`pointer resolve`、`pointer scan` | 自动发现、解释和遍历多级指针路径 |
| `pointer results`、`pointer status`、`pointer rescan`、`pointer compare` | 分页、校验、跨重启验证和比较指针 generation |
| `inspect structure define/list/show/remove` | 定义、查看和隔离不可变结构 |
| `inspect structure snapshot`、`compare`、`shared-code-template` | 捕获/from-trace 快照、比较字段并生成受保护的 Shared Code 草稿 |
| `inspect regions` | 查看目标 committed region、模块归属和 protection |
| `inspect allocations` | 查看 patch journal 所有的 code cave allocation |
| `inspect symbols` | 查看模块、地址表 symbol 和启用中的 AA symbol |
| `freeze start`、`freeze list`、`freeze stop`、`freeze remove` | 运行和管理 Session 所有的数值锁定任务；`remove` 删除已停止/已完成/失败的历史记录 |
| `dump`、`disasm`、`asm` | 查看字节并编解码 x86/x64 指令 |
| `patch write`、`patch nop`、`patch jump`、`patch inject`、`patch inject-asm` | 应用或恢复经过验证的事务式补丁与 code cave |
| `patch list`、`patch restore` | 查看和恢复 patch journal |
| `script check`、`script enable`、`script disable`、`script list`、`script template` | 校验/执行安全 Auto Assembler 子集并生成只读模板 |
| `state list` | 只读汇总已校验的 patch 与 script journal |
| `state prune` | 预览或隔离旧的、无人引用的 released journal |
| `recover list`、`recover show`、`recover apply` | 查看或显式执行不强制覆盖的中断操作恢复 |
| `table add`、`table list`、`table set`、`table freeze`、`table unfreeze`、`table remove` | 管理类型条目、指针偏移语法、写入和条目冻结 |
| `table save`、`table load`、`table import-ct`、`table export-ct`、`table symbol` | 保存地址表、安全适配 CT 文件和管理 symbol |
| `completion` | 生成 PowerShell 补全 |
| `repl` | 启动交互会话 |

权威语法以 `ce COMMAND --help` 和 `ce COMMAND SUBCOMMAND --help` 为准。

## 验证方式

仓库门禁：

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets -- --test-threads=1
cargo build --workspace --release --locked
cargo audit
```

独立真实进程 E2E：

```powershell
New-Item -ItemType Directory -Path artifacts -Force | Out-Null
rustc --edition 2021 -C opt-level=2 -C debuginfo=0 `
  tools\validation-target.rs `
  -o artifacts\ce-validation-target.exe
cargo build --release --locked
.\scripts\run-independent-e2e.ps1
```

E2E 脚本覆盖 26 个进程发现、模块、类型化 I/O、地址表达式、扫描、watch、freeze、patch、汇编、补全、错误、reset、inspect、Unicode 状态路径和输出契约场景。生成的 EXE、状态和命令日志保存在已忽略的 `artifacts/` 下。

结构/Shared Code 回归靶场还会验证完整的 x64 与 i686/WOW64 路径：同一共享 writer、discriminator 比较、只修改选定对象、精确 disable 恢复，以及目标继续运行。

单独执行长时间 REPL soak：

```powershell
.\scripts\run-repl-soak.ps1
```

## 当前限制与 v0.3 方向

当前公开 CLI 尚未提供：

- 通用 Auto Assembler allocation/多 symbol/全进程 AOB/多写入脚本或 Lua 执行；
- DLL 注入和远程线程注入；
- speedhack；
- PDB/DIA 源码 symbol 与 Mono/.NET runtime 集成；
- 内核驱动或受保护进程绕过；
- remote/ceserver 协议；
- 后台 agent 或常驻服务。

这些能力不再是永久排除的产品范围。v0.3 目前已具备状态/恢复基础、自动 pointer map/traversal/rescan、持久 structure compare、trace merge、inspect 视图、SSE 汇编、AA 模板和 x64/WOW64 Shared Code 条件注入。PDB/runtime 集成与发布硬化矩阵属于后续工作。

## v0.2 完成状态与 v0.3 开发

1. v0.2 已打 tag；当前可用 GUI/教程流程已手动验证到第 9 关。
2. v0.3 已实现持久 pointer map、自动多级指针发现、逐级 resolve 诊断、结构快照、trace/state/recovery 视图和 freeze 历史删除。
3. 四玩家 Shared Code 靶场、x64/WOW64 自动化门禁和真实 GUI 第 9 关验收均已完成。
4. v0.3 发布前继续进行打包/干净环境复核，并补齐完整 CE 差距（通用 AA/Lua、受保护进程边界和更广兼容性）。

## 文档索引

- [English README](README.md)
- [变更记录](CHANGELOG.md)
- [迁移指南](MIGRATION.md)
- [发布清单](RELEASE_CHECKLIST.md)
- [`docs/TUTORIAL_STEPS_2_9.md`](docs/TUTORIAL_STEPS_2_9.md)：第 2–9 关的 GUI/教程手动验证记录
- `docs/IMPLEMENTATION_STATUS.md`：当前详细实施状态
- `docs/FINAL_REFACTORING_PLAN.md`：冻结的架构和产品范围决策
- `docs/INDEPENDENT_E2E_TEST_REPORT.md`：独立真实进程测试证据

`docs/cheat-engine` 是仅用于行为研究的上游 Cheat Engine 源码快照，遵循其上游许可证，不属于本 Rust 实现的 MIT 源码。

## 许可证

MIT，见 [LICENSE](LICENSE)。
