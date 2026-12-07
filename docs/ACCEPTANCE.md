# apk · 验收自证清单（ACCEPTANCE）

> 本文件只引用**本仓库内部**的路径与命令；每条结论都能在仓库内按给定方式复现。
> 基准日期：2026-12-07 ｜ 对应版本：`hnlyxiaobing/apk@0.1.4` ｜ 本文件由项目方自证，最终以验收时仓库快照为准。

---

## 1. 逐条验收自证

| # | 验收要求 | 仓库内证据 | 复现方式 | 判定 |
|---|---|---|---|---|
| R0 | 审核通过者无需提交表格，持续开发并上传 GitHub | `git log` 提交历史（跨 2026-11-07 → 2026-11-30，含里程碑与整改提交）；`.github/workflows/ci.yml` 云端运行 | `git log --oneline` / `git rev-parse HEAD` | 符合（见 §5 冻结留痕） |
| R1 | MoonBit 为主要实现语言，`moonc` ≥ `1.0.0-rc1` | 根目录 43 个 `.mbt` 源码（含 `examples/` 与测试文件） + `cmd/main/`；`moon.mod`（`name = "hnlyxiaobing/apk"`，唯一依赖 `bobzhang/zip@0.1.2`）；§4 工具链实测留痕 | `moon version --all` / `moon build` | 符合 |
| R2 | GitHub 仓库公开可访问、提交记录清晰 | 公开仓库 `https://github.com/hnlyxiaobing/apk`；提交信息按 feat/fix/docs/test/ci 与工作包编号组织 | `git log --date=short --pretty=format:'%h %ad %s'` | 符合 |
| R3 | 源码结构清晰、完成立项声明的核心功能 | 根包按领域命名（`apk/arsc/signature/elf/cert/cms/rsa/ecdsa/verify/verity/verity_tree`）；`cmd/main` CLI；`tests/`、`docs/`、`tools/`、`examples/` 职责分离；架构与模块划分见 `docs/ARCHITECTURE.md`，能力映射见 §2 | `moon check --deny-warn` / `moon test` | 符合 |
| R4 | README 说明项目目标、安装方式、使用方法、示例并保证可复现 | `README.md`：定位与能力 / 安装（`moon add` + 冷检出 `moon update`）/ 五分钟上手（可复现示例）/ 命令行与验证 / 测试与 CI / 发布 | 按 README「五分钟上手」复制执行 | 符合 |
| R5 | 使用持续集成工具且覆盖检查、构建、测试 | `.github/workflows/ci.yml`：Gate 0 资产门禁 + 五道门禁（check/build/test/fmt/API 快照）+ native 冒烟 + `examples` + `tests/cli_e2e.py`，全部串行、任一非 0 即 fail；云端最近运行 success | 推送后查看 GitHub Actions；本地按 README「本地复验」串行执行 | 符合 |
| R6 | 至少提供一个可运行示例或最小样例 | CLI `cmd/main`（可运行）；`README.md` 五分钟上手（精确 JSON + EXIT 0）；`examples/basic.mbt` 库调用样例 | `moon run cmd/main --target native -- list tests/fixtures/base.apk --json`（EXIT 0）<br>`moon run examples --target native`（EXIT 0） | 符合 |
| R7 | 提供覆盖核心功能路径的完整测试 | `*_test.mbt` / `*_wbtest.mbt` + `tests/cli_e2e.py`；口径与逐层覆盖见 §3 | `moon test`（224/224）/ `python tests/cli_e2e.py`（全 PASS） | 符合 |
| R8 | 发布到 mooncakes.io | 版本、发布源提交、包哈希与安装命令见 §5；`moon.mod` 版本 `0.1.4` 与 README 安装命令一致 | `moon add hnlyxiaobing/apk@0.1.4`（干净目录可解析）<br>`python tools/check-assets.py` 校验版本口径 | 符合 |
| R9 | 使用 OSI 认可的开源许可证，参考/移植符合原许可 | `LICENSE`（Apache-2.0，真实版权行 `Copyright 2026 hnlyxiaobing`）；`NOTICE`（依赖归属 + AOSP 规范 CC-BY-4.0 署名 + 自研声明 + 版本撤回）；`tests/ASSETS.md`（全部测试样本受控自建、附哈希与生成器）；`tools/check-assets.py` 资产门禁 | `python tools/check-assets.py`（EXIT 0） | 符合 |

## 2. 预期使用场景与核心能力兑现

| 预期使用场景 / 拟实现核心功能 | 仓库内实现证据 | 仓库内测试证据 | 复现 |
|---|---|---|---|
| ZIP 中央目录索引、按名惰性解压（stored/deflate） | `apk.mbt` `Apk::open` / `Apk::entry` / `EntryName`；`moon.pkg` 引入 `bobzhang/zip/deflate` | `apk_test.mbt`、`integrity_test.mbt` | `moon test` |
| ZIP64 拒绝、4 字节对齐校验 | `apk.mbt` `ApkError::Zip64Unsupported` / `ZipEntryRef::is_aligned` | `apk_test.mbt`（ZIP64 三组 + 对齐用例） | `moon test` |
| manifest 原始字节、多 dex 条目列表 | `Apk::manifest()` / `Apk::dex_files()` | `fixtures_test.mbt`、`fixtures_combined_test.mbt` | `moon test` |
| `lib/<abi>/*.so` 归类 + ELF 头交叉校验 | `Apk::native_libs()` / `NativeLib::elf_abi()` | `elf_test.mbt`、`elf_recon_test.mbt`、`w7_test.mbt` | `moon test` |
| 签名 v1/v2/v3/v3.1 结构与摘要校验 | `Apk::signatures()` / `Apk::signature_checks()`（`signature.mbt`） | `signature_test.mbt`、`verify_wbtest.mbt`、`fixtures_combined_test.mbt` | `moon test` |
| `resources.arsc` 完整展开 | `Apk::resource_table_full()` + `arsc.mbt` | `arsc_test.mbt` | `moon test` |
| 10 类 `ApkError`、畸形输入不 panic | `apk.mbt` `ApkError` 变体 | `fixtures_malformed_test.mbt`、`verify_wbtest.mbt`、`l1_property_test.mbt` | `moon test` |
| CLI `list` / `extract` / `certs` / `verify` + `--json` | `cmd/main/main.mbt` | `cmd/main/main_wbtest.mbt`、`tests/cli_e2e.py` | `moon run cmd/main --target native -- list tests/fixtures/base.apk --json` |
| ELF 只读侦察（`DT_NEEDED` / `Java_*` / Dart AOT 标记） | `NativeLib::elf_info()` / `needed_libraries()` / `jni_exports()` / `dart_snapshot_refs()` | `elf_recon_test.mbt`、`w8_test.mbt`、`w7_test.mbt` | `moon test` |
| 不安全条目名拒绝 + 256 MiB 上限 + 退出码 1 | `cmd/main/main.mbt` `is_safe_entry_name` / `max_extract_bytes` / `entry_capped` | `cmd/main/main_wbtest.mbt`、`w2_memory_test.mbt`、`tests/cli_e2e.py` | `python tests/cli_e2e.py` |
| 通用性：`ContainerIndex` 可替换、纯 MoonBit、wasm/native 皆可 | `apk.mbt` `pub trait ContainerIndex`；`moon.pkg` 无跨模块 import；`moon.mod preferred_target = "wasm"` | 五道门禁 + native CLI 实跑 | `moon build` / `moon run ... --target native` |

### 加分项（正向超预期实现，均有实现与测试）

- `Apk::verify_signatures()`：v1 CMS signerInfo 与 v2/v3/v3.1 的 **RSA PKCS#1 v1.5 / RSA-PSS、ECDSA P-256/P-384 真公钥验签**（`verify.mbt` / `rsa.mbt` / `ecdsa.mbt` / `cms.mbt` / `bigint.mbt`）。
- `Apk::certificate_infos()`：X.509 证书结构事实（`cert.mbt`；CLI `certs`）。
- `Apk::verity_tree_check()`：fs-verity Merkle 根重算（`verity_tree.mbt`；`tools/verify_verity_ref.py` / `tools/verify_verity_e2e.py` 交叉校验脚本）。
- 组合签名受控样本 `tests/fixtures/fx-multidex-v1v2v3.apk`：v1+v2+v3 三方案齐全，`verify` 输出三行 `VERIFY|...|true|true|true|SHA256withRSA`。

## 3. 测试口径（三段，互不冒充）

### 3.1 常驻通过（计入通过数）

- `moon test`：**224 passed / 0 failed**（2026-12-07 本机实测；2026-11-30 为 220，本次新增 4 个签名算法 ID 端到端回归用例后为 224）。
- `python tests/cli_e2e.py`：**PASS=53 / FAIL=0 / SKIPPED=0**（L4 端到端：退出码矩阵、JSON 字段契约、抽取哈希与 `zipfile` 独立引用一致、恶意条目名整体拒绝、失败路径不 panic）。
- `python tools/check-assets.py`：41 项检查全部通过（fixture 哈希/内嵌副本/生成器复现/打包清单/版本口径）。

### 3.2 显式 `#skip`（不计入通过数；逐条给出理由与等价覆盖）

| 位置 | 用例 | 理由 | 等价确定性覆盖 |
|---|---|---|---|
| `elf_test.mbt:200` | 真实第三方 `.so` 差分 | 外部二进制不入库（许可红线） | `w7_test.mbt`（受控合成 ELF 全链路）、`elf_recon_test.mbt`、`elf_test.mbt` 其余用例 |
| `verify_test.mbt:61/73` | apksigner oracle 差分（真实 RSA / 篡改） | 需 Android SDK build-tools，属外部 oracle | `verify_wbtest.mbt`（RSA PKCS#1/PSS、ECDSA、篡改 fail-closed）、`fixtures_combined_test.mbt`（真验签三方案） |
| `fixtures_malformed_test.mbt:221` | 未知 chunk | ZIP 无 chunk 概念（该用例属 AXML 层） | 同类畸形输入由 `fixtures_malformed_test.mbt` 其余用例覆盖 |
| `fixtures_test.mbt:212/220` | `phone-1.6.0` / `tv-2.6.1` 真实样本黄金 | 第三方样本许可不明、不入库 | 受控自建 `fx-multidex-*` 与组合签名样本覆盖同构结构 |
| `fixtures_test.mbt:230` | L3 真机测试 | 需 adb + 设备，属设备侧验证 | 解析侧由容器/签名/ELF 常驻用例覆盖 |

### 3.3 外部 oracle（可选人工验证，不计入通过）

- `tests/apksigner_oracle_diff.py`：需 Android SDK build-tools；缺失时按纪律显式 `SKIPPED`（exit 78），不进 CI、不冒充通过。
- 开发期曾以 build-tools r34 实跑 3 真 RSA + 3 篡改 **6/6 AGREE**（历史记录见 `docs/CHANGELOG.md`，属一次性人工验证）。
- 真实第三方 APK / `.so` 样本**永不入库**：只在仓库外路径做一次性只读冒烟，不进入 CI、发布包或 `tests/ASSETS.md` 白名单。

## 4. 工具链留痕

本机实测（2026-11-30，串行执行）：

```text
moon    0.1.20261126 (ccd306a 2026-11-26) ~\.moon\bin\moon.exe
moonc   v1.0.0-rc1+3c0520448 (2026-11-26) ~\.moon\bin\moonc.exe
moonrun 0.1.20261126 (ccd306a 2026-11-26) ~\.moon\bin\moonrun.exe
```

说明：CI 安装官方 `latest` 工具链（官方 CDN 只分发 latest，版本化产物实测 403）；**五道门禁不报错即通过**，本机构建号仅作为仓库内静态证据记录，**不作为 CI 版本锁定或最低版本断言**。

远端仓库元数据（2026-11-30 经 GitHub 公开 API 核验）：`private=false`、`visibility=public`、`language=MoonBit`、`license.spdx_id=Apache-2.0`、`default_branch=master`。

## 5. 发布、资产处置与冻结留痕

### 5.1 发布记录

| 项 | 值 |
|---|---|
| 包名 | `hnlyxiaobing/apk` |
| 版本 | `0.1.4` |
| 发布源提交（C2） | `06bb2e0b703b8a0b40ddea6b9d1bac2eff9aee58`（提交信息：`chore(release): bump version to 0.1.4`） |
| 版本标签 | `v0.1.4`（annotated tag，tag 对象 `5eb5941cdb5b78710ee14dce50291899c60bdb91` → 提交 C2） |
| 发布日期 | 2026-12-07 |
| 发布包 | 80 个文件 / 325,720 B / SHA-256 `9ca4e1d678caad599726aaa877f1dfb45de9d92ec15de0366d005f205eb1fda1` |
| 下载地址 | `https://download.mooncakes.io/user/hnlyxiaobing/apk/0.1.4.zip`（实测 HTTP 200；下载包 SHA-256 与本地 `moon publish` 产物逐字节一致） |
| 安装命令 | `moon add hnlyxiaobing/apk@0.1.4`（干净临时项目解析到 0.1.4，EXIT 0） |
| 云端 CI | run `47789486895`（HEAD `06bb2e0`）success |
| 本次变更范围 | **v2/v3 摘要算法 ID 映射修正至 AOSP 口径**（官方验收缺陷修复）：`signature.mbt` 映射表与 `verify_v2` fail-closed 收紧、`verify.mbt` 复用单一事实来源、生成器 `digest_alg_id = sig_alg_id`；**无公开 API 变更**（`pkg.generated.mbti` 零 diff）；测试 220 → 224 |
| 上一版 | `0.1.3`（2026-11-30 发布，发布源 C=`c46d99b`，包 SHA-256 `8348e4ebeae02a314b5014dba4f4953fbce115b908eb62dd7620a8d5bc1e0a43`；**含本次修复的缺陷**，仅被 0.1.4 取代） |
| 旧版本处置 | `0.1.0` 已弃用（`moon deprecate hnlyxiaobing/apk --reason "0.1.0 withdrawn: contained test fixtures with unverified provenance; use 0.1.1 or later"`）；请使用 `0.1.4` 或更高版本 |

### 5.1.1 缺陷修复说明（2026-12-07，官方验收整改）

官方验收结论「有效的 Android v2/v3 签名样本被误判为摘要不匹配」经实证复现**成立**，已修复并重发为 `0.1.4`。

- **根因**：`content_digest_algorithm_name` 违反 AOSP `getContentDigestAlgorithm` 口径 —— 摘要记录 ID 是
  **签名算法 ID**，digest 由该签名算法绑定的内容摘要算法算出，原实现方向相反。`0x0104`（PKCS#1 v1.5 + SHA2-512）
  被误映射为 SHA-256 导致必然失配；`0x0201`/`0x0202`（ECDSA）、`0x0301`（DSA）被判 `unknown` 跳过导致恒判失败；
  `0x0105` 为规范中不存在的臆造 ID。
- **复现证据**：`keytool` 自建 EC P-256 密钥 + `apksigner sign --v2 --v3` 签出真实样本，修复前本库 CLI 实测
  `digest_ok=false` 而同进程 `crypto_verified=true`、`apksigner verify` 判 VERIFIED —— 同一份签名自相矛盾。
  修复后该样本 `digest_ok` 为 `true`。
- **缺陷逃逸原因**：6 个内嵌样本的摘要记录 ID 实测仅覆盖 `0x0103`/`0x0102`，无一覆盖 `0x0101`/`0x0104`/`0x0201`/`0x0202`/`0x0301`；
  `T-W6-RSA-v2 (0x0104)` 只断言 `crypto_verified` 未断言 `digest_ok`；更深的根因是生成器
  `gen_w6_fixtures.py` 把摘要记录 ID 硬编码为 `0x0102`/`0x0103`，与签名算法 ID 脱钩，使样本与真实 APK 脱节。
- **回归防线**：新增 `sig_algo_regression_test.mbt` + 两个真实 apksigner 样本（`fx-sig-ecdsa256.apk` / `fx-sig-rsa512.apk`）；
  `apk_wbtest.mbt` 重写映射与聚合断言；`verify_wbtest.mbt` 补 `digest_ok` 断言。
  **有效性已反向验证**：回退到错误映射后 4 个测试立即失败。
- **旧版影响（如实披露）**：`0.1.3` 及更早版本**均含该缺陷**，会把有效 ECDSA / RSA-SHA512 签名的 APK 误判为摘要不匹配；
  请使用 `0.1.4` 或更高版本。

### 5.2 资产处置与残余风险披露

- 已从 HEAD 移除：`tests/fixtures/tvshell-debug.apk`（21,208 B）、`tvshell-debug.resources.arsc`（40 B）、`fixtures_test.mbt` 中的内嵌字节块、`final_test.txt`（0 B）。
- 替代方式：新增纯标准库生成器产出的受控自建样本 `fx-multidex-v1v2v3.apk`（v1+v2+v3 组合签名）；畸形输入/arsc 用例改指受控自建 `fx-multidex-v1.apk` / `base.apk`。
- 归属：`NOTICE` 补齐项目版权、`bobzhang/zip@0.1.2` 依赖归属、AOSP APK Signature 规范的 CC-BY-4.0 署名与链接、测试样本自研声明、`0.1.0` 撤回说明。
- **残余风险（如实披露）**：弃用不等于删除。`0.1.0` 的已下载副本、fork、CDN 缓存，以及公开 git 历史中包含的旧样本字节，无法保证彻底收回；本次未做历史重写（高风险、且非验收必需），通过「书面撤回 + 版本弃用 + 干净重发 + 未来防复发门禁」降低持续传播。2026-11-30 复核：旧版直链 `https://download.mooncakes.io/user/hnlyxiaobing/apk/0.1.0.zip` 仍返回 HTTP 200（330,046 B），弃用标记不阻止直接下载；当前 HEAD 中该样本已无文件实体（旧名仅见于 CHANGELOG / ACCEPTANCE 的处置说明文字），`0.1.2` 发布包清单亦无该文件名。

### 5.3 最终冻结留痕（验收快照）

| 项 | 值 |
|---|---|
| 最终冻结 HEAD | 纯留痕提交 E（即本文件所在提交；`git rev-parse HEAD` 可复核；E 只追加 0.1.4 发布记录与冻结记录，不含功能变更） |
| `git rev-parse origin/master` | 与 HEAD 一致（`git rev-parse HEAD` == `git rev-parse origin/master`） |
| 工作树状态 | 洁净（`git status --short` 为空；无未跟踪文件） |
| 云端 CI | E 的 `ci` workflow 全绿（GitHub Actions 页面可核验：Gate 0 + 五道门禁 + native 冒烟 + examples + E2E） |
| 发布源 C2 与留痕提交 E 的关系 | 发布源是标签 `v0.1.4` / 提交 C2；最终 HEAD（E）仅追加发布与冻结的纯留痕记录，**不冒充发布包内容**；验收快照以 E 为准，发布包追溯以 C2 为准 |
| master 分支状态 | 自 E 起冻结至验收结束；后续改动只走独立分支，不推送 master |
