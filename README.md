# DFM PAK cover-model dumper

从用户有权处理的 Delta Force Mobile PAK 中，生成可复现的 DFCOL 静态碰撞模型，
用于掩体、遮挡和 linecast 判断。

这个仓库按“完整 source checkout”交付：克隆后的同一个目录已经包含流水线所需的
全部项目工具源码，不需要再指定仓库外的 patched `repak`、索引器、解包器或地图
生成器路径。

```text
vendor/repak/                         patched repak Rust 源码
tools/build_pak_index.py              PAK 索引器
tools/extract_map_assets.py           地图碰撞资源解包器
tools/generate_mobile_dfcols.py       DFCOL 生成器
src/dfm_cover_dump/                   计划、执行和独立校验 CLI
bootstrap.ps1                         构建 checkout 内的 repak
dfm-cover-dump.ps1                    从 checkout 运行 CLI
```

`vendor/repak/target/` 中的可执行文件是本机构建产物，不入库。计划默认解析以上
bundled 路径；`--repak`、`--indexer`、`--extractor` 和 `--generator` 只保留给
明确的开发调试，不是正常运行的必填项。

## DFCOL 的含义

DFCOL 是供程序查询的静态碰撞模型，不是视觉地图导出。它保留三角网格、高度场、
盒体、凸体及其 actor 放置关系，并有意省略材质、纹理、渲染网格和纯视觉 LOD。
因此，DFCOL 完整性验证通过也不代表得到了一张可渲染地图；最终掩体判断仍应在
真实消费者中做 BVH/linecast self-test。

## 运行要求与本地输入

构建和运行 checkout 需要：

- Windows PowerShell；
- Python 3.11 或更新版本（项目 Python 代码仅使用标准库）；
- Rust/Cargo；`bootstrap.ps1` 使用 Rust 1.88.0 构建 bundled `repak`。

仓库之外只保留用户提供的运行数据：

- 当前游戏版本、用户有权处理的 PAK 目录；
- 当前版本的本地 `config/keyring.local.json`，仅在加密 PAK 需要时使用；
- 所选 PAK 不具备完整依赖时，单独提供的 Forrest 或 SecretService mobile
  `MapsCooked` 输入。Forrest 根也可为非 SecretService 地图补充缺失的共享碰撞
  body。

PAK、真实 keyring、解包内容和生成模型都不属于仓库。Rust crates 以及需要解压
Oodle 数据时的 pinned companion 也可能在首次构建或使用时获取；companion 在
使用前按 bundled loader 中固定的哈希校验。

## Clone、bootstrap、运行

```powershell
git clone <repository-url> dfm-pak-cover-model-dumper
Set-Location .\dfm-pak-cover-model-dumper
.\bootstrap.ps1
.\dfm-cover-dump.ps1 doctor
```

若需要处理加密 PAK，复制模板并只在本机填写当前版本的值：

```powershell
Copy-Item .\config\keyring.example.json .\config\keyring.local.json
notepad .\config\keyring.local.json
```

`config/keyring.local.json` 已被忽略。计划中可以出现该文件的本地路径，但 AES
key 值不会进入命令行参数、计划 JSON 或日志；索引器和解包器只通过标准输入把
匹配 GUID 的 key 值交给 patched `repak`。不配置 keyring 时，加密 PAK 会
fail closed。

建议把 PAK、工作目录和输出目录放在 checkout 外：

```powershell
$PakRoot = "..\dfm-runtime\paks"
$WorkDir = "..\dfm-runtime\work"
$OutputDir = "..\dfm-runtime\output"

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

.\dfm-cover-dump.ps1 verify $OutputDir
```

`plan` 会自动使用 bundled 工具，并在默认文件存在时使用本地 keyring。可重复
传入 `--map NAME` 选择地图；用 `--forrest-input DIR` 接入 Forrest 地图来源及
非 SecretService 地图的受限碰撞 fallback，用 `--secret-service-input DIR`
接入 SecretService 的 authoritative mobile `MapsCooked`。
解包和生成阶段都默认拒绝覆盖各自的非空目标树；确认替换旧内容时，在创建计划
时传入 `--overwrite`。该选项同时交给 extractor 和 generator，两阶段都先完成
整树 staging，再通过 backup/publish 切换目标。

已知地图标识为 `AZ-5`、`Brakkesh`、`Dam_Iris`、`SecretService`、
`SpaceCenter`、`Tide` 和 `Forrest`。名称存在不等于当前 PAK 输入具备生成所需的
全部碰撞依赖。

选择 `--map SpaceCenter`（或默认导出包含该地图）时，会同时生成
`SpaceCenter.dfcol`（WithoutEvent）和 `SpaceCenter_WithEvent.dfcol`。两份文件
分别使用各自的事件状态层，不合并互斥的箱体位置，也不额外生成
`SpaceCenter_WithoutEvent.dfcol`。`--audit` 同时检查两种状态；任一状态缺少
资源或数量不匹配，整次生成失败，不会发布只有一份地图的结果。

所有地图及其状态统一记录在 **`dfcol_mobile_manifest.json`**。SpaceCenter 的
两个文件列在 `maps.SpaceCenter.states`，默认文件仍为 `SpaceCenter.dfcol`。
Forrest 的四种状态也保存在同一份 manifest，不再另写
`Forrest.dfcol.manifest.json`；`verify` 保留对旧输出目录的兼容读取。
本次 SpaceCenter 数量配置已核对至 CN Mobile `1.201.37119.49`，其他地图的
版本绑定保持原样。

更完整的操作见 [快速开始](docs/QUICKSTART.md)，边界与实现约束见
[架构](docs/ARCHITECTURE.md)、[bundled 工具契约](docs/TOOL_CONTRACTS.md)、
[碰撞模型语义](docs/COVER_MODEL.md)、[数据边界](docs/DATA_BOUNDARY.md) 和
[安全策略](SECURITY.md)。

## 开发检查

```powershell
$env:PYTHONPATH = 'src'
python -m compileall -q src tests tools
python -m unittest discover -s tests -v
git diff --check
```

测试只能使用独立制作的 synthetic fixtures。提交前必须检查 `git status` 和
暂存 diff，确认没有 PAK、key、cooked asset、清单或 DFCOL 进入 Git。
