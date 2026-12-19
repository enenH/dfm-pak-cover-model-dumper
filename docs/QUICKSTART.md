# 快速开始

仓库包含 patched `repak` 源码、PAK 索引器、地图资源解包器和 DFCOL
生成器。克隆后只需本机已有 Python、Rust/Cargo，以及你有权处理的当前版本
游戏 PAK 和对应密钥；不再依赖仓库之外的脚本目录。

## 1. 克隆并构建

需要 Python 3.11 或更新版本，以及可用的 Cargo。`bootstrap.ps1` 使用固定的
Rust 1.88.0 工具链构建 bundled `repak`，不会自动安装 Python、Rust 或 Rust
toolchain。

```powershell
git clone <repository-url> dfm-pak-cover-model-dumper
Set-Location .\dfm-pak-cover-model-dumper
.\bootstrap.ps1
```

若系统没有 `cargo +1.88.0` 对应工具链，脚本会停止并打印手动安装或使用兼容
Cargo 构建的命令。构建完成后可以随时检查四个 bundled 工具：

```powershell
.\dfm-cover-dump.ps1 doctor
```

## 2. 配置本地 keyring

只复制模板，不要把真实密钥写进命令、计划文件或 Git：

```powershell
Copy-Item .\config\keyring.example.json .\config\keyring.local.json
notepad .\config\keyring.local.json
```

按模板替换 `guid` 和 `key` 占位符。`config/keyring.local.json` 是默认本地
路径；存在时 `plan` 会自动把它交给索引器和解包器。不配置 keyring 时只支持
未加密 PAK，并会对需要密钥的 PAK fail closed。

密钥属于具体游戏版本。更新游戏后应重新取得并核对当前版本的 PAK 与密钥，
不要沿用旧版本结果。

## 3. 扫描、计划和运行

下面用 checkout 内已被 Git 忽略的 `.local` 目录演示完整流程，避免依赖任何
本机盘符字面量。也可以把同样三个目录放在 checkout 外；无论放在哪里，都不能
提交其中的运行数据：

```powershell
$PakRoot = ".\.local\authorized-paks"
$WorkDir = ".\.local\cover-work"
$OutputDir = ".\.local\cover-output"

.\dfm-cover-dump.ps1 scan $PakRoot `
  --json "$WorkDir\pak-inventory.json"

.\dfm-cover-dump.ps1 plan `
  --pak-root $PakRoot `
  --work-dir $WorkDir `
  --output-dir $OutputDir `
  --json "$WorkDir\plan.json"

.\dfm-cover-dump.ps1 run "$WorkDir\plan.json" --dry-run
.\dfm-cover-dump.ps1 run "$WorkDir\plan.json" `
  --json "$WorkDir\run-report.json"
```

`plan` 默认使用仓库内的四个 bundled 工具。可重复传入 `--map NAME` 只生成
指定地图。解包和生成阶段都默认拒绝覆盖各自的非空目标树；确认需要替换旧结果
时，重新生成带 `--overwrite` 的计划。该选项同时授权两阶段通过整树
staging/backup 发布替换结果。

选用 `--map SpaceCenter` 会同时导出 `SpaceCenter.dfcol`（WithoutEvent）和
`SpaceCenter_WithEvent.dfcol`。无需分别创建两个计划，也不要把两态几何合并。
生成目录中只有一份 `dfcol_mobile_manifest.json`，包含所有选中地图、状态文件、
校验值和来源记录；Forrest 不再另写 companion manifest。

生成完成后做结构和完整性检查：

```powershell
.\dfm-cover-dump.ps1 verify $OutputDir
```

该检查验证 DFCOL 结构、边界、CRC、哈希和 manifest，不等同于真实消费者的
BVH/linecast 上机或 host self-test。

## Git 数据边界

以下内容只保留在本机，绝不能提交：

- `config/keyring.local.json`、任何 AES key 或包含 key 的日志；
- 原始 `.pak`、解包后的 `.uasset/.uexp/.umap` 等商业游戏资产；
- 工作目录、索引清单、生成的 `.dfcol` 和其他模型产物。

仓库的忽略规则是最后一道防线；提交前仍应运行 `git status` 并人工核对。
