# CHANGELOG

> 本目录自 2026-11-16（M0）建立，登记每个工作包合入：日期 / 工作包 / 新增 pub 声明清单 / 快照 diff 结论 / 测试增量。

## 2026-12-28 · 0.1.5（升级第三方依赖 bobzhang/zip 0.1.2 → 0.1.5）

| 项 | 值 |
|---|---|
| 发布源提交 | `582acb7cc59632258cd88d36057b9249e8100182`（`chore(release): 升级 bobzhang/zip 至 0.1.5 并发布 0.1.5`），标签 `v0.1.5`（tag 对象 `424fcc0b74e00959aa5d64369a3bca4148a8a4ae`），均已推送 origin |
| 发布包 | `hnlyxiaobing/apk@0.1.5`：80 文件 / 328,703 B / SHA-256 `56b3ce8e089d39d5216446bccf08e666001d04d313121b3606a92709480299bd`（`moon publish` 返回 Server status: 200 OK） |
| 下载复核 | GET `https://download.mooncakes.io/user/hnlyxiaobing/apk/0.1.5.zip` → HTTP 200，下载包 SHA-256 与本地发布产物完全一致 |
| 安装复核 | 干净临时项目 `moon add hnlyxiaobing/apk@0.1.5` 退出码 0，解析到 `hnlyxiaobing/apk@0.1.5` 与 `bobzhang/zip@0.1.5` |

- **变更内容**：`moon.mod` 中第三方依赖 `bobzhang/zip` 由 `0.1.2` 升级到注册表最新版 `0.1.5`；同步 `moon.mod` / `README.md` 版本号至 `0.1.5`。
- **新增 pub 声明**：无（本模块公开 API 零变更）。
- **快照 diff**：接口定义零变化（仅工具链 `moon info` 统一更新三处 `pkg.generated.mbti` 首行注释）。
- **测试与门禁**：`moon check --deny-warn`、`moon build`、`moon test`（224 通过 / 7 显式 skip / 0 失败）、`moon fmt --check` 全部通过；`python3 tools/check-assets.py` 通过。
- **旧版状态**：`0.1.4` 及更早版本声明依赖 `bobzhang/zip@0.1.2`，保持可用。

## 2026-12-07 · 0.1.4 发布记录（v2/v3 摘要算法 ID 映射修正 — 官方验收缺陷修复）

| 项 | 值 |
|---|---|
| 发布源提交 | `06bb2e0b703b8a0b40ddea6b9d1bac2eff9aee58`（`chore(release): bump version to 0.1.4`），标签 `v0.1.4`（tag 对象 `5eb5941cdb5b78710ee14dce50291899c60bdb91`） |
| 发布包 | `hnlyxiaobing/apk@0.1.4`：80 文件 / 325,720 B / SHA-256 `9ca4e1d678caad599726aaa877f1dfb45de9d92ec15de0366d005f205eb1fda1` |
| 下载复核 | GET `https://download.mooncakes.io/user/hnlyxiaobing/apk/0.1.4.zip` → HTTP 200；下载包与本地 `moon publish` 产物 SHA-256 逐字节一致 |
| 安装复核 | 干净临时项目 `moon add hnlyxiaobing/apk@0.1.4` 解析到 0.1.4，EXIT 0；已安装包内 `signature.mbt` 含修正后映射、`sig_algo_regression_test.mbt` 与两个新样本均在 |
| 云端 CI | run `47789486895` / `47789465046`（HEAD `06bb2e0`）success |
| 变更范围 | **无公开 API 变更**（`pkg.generated.mbti` 零 diff）；修正 v2/v3 摘要算法 ID 映射至 AOSP 口径、`verify_v2` 收紧为 fail-closed、`verify.mbt` 复用单一事实来源、生成器 `digest_alg_id = sig_alg_id`；测试 220 → **224** |
| 旧版状态 | 0.1.3 / 0.1.2 / 0.1.1 保持可用但**含该缺陷**（0.1.3 及更早会把有效 ECDSA / RSA-SHA512 样本误判摘要不匹配）；0.1.0 已弃用 |
| 冻结 | 发布源 `v0.1.4` / `06bb2e0`；HEAD == origin/master；工作树洁净 |

### 缺陷与根因

官方验收结论「有效的 Android v2/v3 签名样本被误判为摘要不匹配」经实证复现**成立**。

- **复现**：`keytool` 自建 EC P-256 密钥 + `apksigner sign --v2 --v3` 签出真实样本，本库 CLI 实测
  `digest_ok=false` 而同进程 `crypto_verified=true`、`apksigner verify` 判 VERIFIED —— 同一份签名自相矛盾。
- **根因**：`content_digest_algorithm_name` 违反 AOSP `getContentDigestAlgorithm` 口径。摘要记录 ID 是
  **签名算法 ID**，digest 由该签名算法绑定的内容摘要算法算出；原实现方向相反：
  `0x0104`（PKCS#1 v1.5 + SHA2-512）误映射为 SHA-256 → 必然失配；`0x0201`/`0x0202`（ECDSA）、
  `0x0301`（DSA）判 `unknown` 直接跳过 → 恒判失败；`0x0105` 为规范中不存在的臆造 ID。
- **同仓口径分裂**：`verify.mbt` 的签名值验签算法 ID 判定本就正确，两处不一致即缺陷证据。

### 缺陷逃逸原因（测试盲区）

- 6 个内嵌样本的摘要记录 ID 实测仅覆盖 `0x0103` / `0x0102`，**无一覆盖 `0x0101`/`0x0104`/`0x0201`/`0x0202`/`0x0301`**。
- `T-W6-RSA-v2 (0x0104)` 只断言 `crypto_verified`，**未断言 `digest_ok`**，恰好绕过缺陷。
- **更深根因**：生成器 `gen_w6_fixtures.py` 的 `build_value()` 把摘要记录 ID 硬编码为 `0x0102`/`0x0103`，
  与签名算法 ID 脱钩 —— `fixture_apk_v2_sha512`（签 0x0104）实际写 0x0102、`fixture_apk_ecdsa`（签 0x0201）
  实际写 0x0103。**测试全绿只是因为样本与真实 APK 脱节。**
- `apk_wbtest.mbt` 原有断言还把错误行为锁死（`content_digest_algorithm_name(0x0201U) == "unknown"`）。

### 修复

- 映射表改为 AOSP 全表（`0x0101`/`0x0103`/`0x0201`/`0x0301` → SHA-256；`0x0102`/`0x0104`/`0x0202` → SHA-512）；
  verity ID（`0x0421`/`0x0423`/`0x0425`）保持 `unknown` 交由 `verity_tree.mbt`。
- `verify_v2` 收紧为 fail-closed：**至少一条可验证 且 所有可验证记录全部一致**（原「任一匹配即 true」会掩盖失配）。
- `verify.mbt` 的 `digest_ok` 改为复用 `self.verify_v2(rec)`，消除两处口径漂移。
- 更正 `signature.mbt` 头部「本库未实现 RSA/ECDSA 验签」的失实声明（`verify.mbt` 已实现）。
- 生成器改为 `digest_alg_id = sig_alg_id`；修正后内嵌样本真正覆盖 `0x0101`/`0x0102`/`0x0103`/`0x0104`/`0x0201`，
  三个样本哈希因此变更（已同步 `tests/ASSETS.md`）。

### 回归测试

- 新增 `sig_algo_regression_test.mbt`（109 行）+ 两个**真实 apksigner 样本**入库：
  `fx-sig-ecdsa256.apk`（摘要记录 0x0201）、`fx-sig-rsa512.apk`，端到端断言 `digest_ok` 与 `crypto_verified` 一致，
  含两个篡改负向用例防回归。
- `apk_wbtest.mbt` 重写映射与聚合断言（全表 + `0x0104`/`0x0201`/`0x0202` 正向 + 篡改/混合记录负向）。
- `verify_wbtest.mbt` 补上 `0x0102` / `0x0104` 的 `digest_ok` 断言（原缺失）。
- **有效性反向验证**：临时回退到错误映射后 **4 个测试立即失败**，确认新测试真正锁住缺陷（非假覆盖）。

### 验证

`moon test` **224/224**（原 220）；`check --deny-warn` / `build` / `fmt --check` / `moon info`（`.mbti` 零 diff）全绿；
`tools/check-assets.py` **41 项 PASS**；真实 ECDSA 样本 `digest_ok` 由 `false` → `true`；
三组样本 apksigner 外部交叉验证均 VERIFIED。

## 2026-11-30 · 0.1.3 发布记录（文档口径一致性修复）

| 项 | 值 |
|---|---|
| 发布源提交 | `c46d99b34f303edb2338b4c2dcbae2802a96dbbd`（`chore(release): bump version to 0.1.3`），标签 `v0.1.3`（tag 对象 `e97ab7fbcaf6d1204caf260e93b2c801d502a11a`） |
| 发布包 | `hnlyxiaobing/apk@0.1.3`：77 文件 / 298,544 B / SHA-256 `8348e4ebeae02a314b5014dba4f4953fbce115b908eb62dd7620a8d5bc1e0a43` |
| 下载复核 | GET `https://download.mooncakes.io/user/hnlyxiaobing/apk/0.1.3.zip` → HTTP 200；下载包与本地 `moon publish` 产物 SHA-256 逐字节一致 |
| 安装复核 | 干净临时项目 `moon add hnlyxiaobing/apk@0.1.3` 解析到 0.1.3，EXIT 0 |
| 变更范围 | 签名结论字段口径一致性修复（`README.md` / `docs/ARCHITECTURE.md` / `signature.mbt` 注释）、CI Gate 5 纳入 `examples/pkg.generated.mbti`、旧版残余风险披露精确化；无公开 API / 测试逻辑变更（`moon test` 220/220 不变） |
| 旧版状态 | 0.1.2 / 0.1.1 保持可用；0.1.0 已弃用（直链仍可下载的风险已在 `docs/ACCEPTANCE.md` 如实披露） |
| 冻结 | 最终 HEAD 为纯留痕提交（发布源始终为 `v0.1.3` / `c46d99b`）；HEAD == origin/master；工作树洁净 |

## 2026-11-16 — M0 工作包

| 项 | 值 |
|---|---|
| 日期 | 2026-11-16 |
| 工作包 | W9 边界裁决与文档漂移清理 + 测试系统骨架（M0 地基） |
| 新增 pub 声明 | **无**（纯文档/注释变更，`pkg.generated.mbti` 零 diff） |
| 快照 diff 结论 | 零 diff（mbti 不变，纯加法判定 N/A） |
| 测试增量 | `tests/ASSETS.md` 建立（6 件 fixture SHA-256 登记）；L1 变形律/错误簿记见测试系统文档 |

### 本次合入内容

- **W9.1**：README 非目标补 ELF 只读深度上限（不做反汇编/符号执行/重定位展开/装载、不做 Dart AOT 快照对象图/指令表/版本语义）。
- **W9.2**：README §2 补 `resources.arsc` 归属裁决——语义归属判给外部 `axml` 库；本库 `resource_table_full` / `parse_resources_arsc` 自本日起冻结不再增强（API 冻结保留兼容）。
- **W9.3**：注释漂移清理——`apk.mbt`/`crypto.mbt`/`elf.mbt`/`fixtures_test.mbt`/`apk_test.mbt` 对不存在的 `docs/DESIGN.md`/`docs/DECISIONS.md`/`docs/API.md` 的引用，改为指向 `docs/2026-11-16-container-trust-dev-plan.md` §1 / `docs/2026-11-16-test-system-design.md` §10；不改动任何代码逻辑。
- **W9.4**：建立 `tests/ASSETS.md`（闭合 B15），登记 6 件 fixture SHA-256 与来源口径；`tvshell-debug.apk` / `tvshell-debug.resources.arsc` 标注「来源待核」。
- **测试系统骨架**：L0 既有样例（93/93 通过）与 `tests/ASSETS.md` 账本落地；错误变体簿记与 L1 变形律随后续里程碑随包扩展。

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（93/93）/ `moon fmt --check` / `moon info` + mbti 零 diff，全绿。

## 2026-11-17 — M1 工作包

| 项 | 值 |
|---|---|
| 日期 | 2026-11-17 |
| 工作包 | W1 批量完整性报告 API（首个「能力+测试」闭环） |
| 新增 pub 声明 | `pub(all) struct IntegrityCheck` + `pub fn Apk::integrity_checks(Self) -> Array[IntegrityCheck]` |
| 快照 diff 结论 | **纯加法**（T-W1-4）：新增 1 struct + 1 fn，零 modify/delete |
| 测试增量 | `integrity_test.mbt`：T-W1-1 全绿 ok 全 true / T-W1-2 坏 CRC 条目 ok=false 且其余不受影响 / T-W1-3 与 `entry` raise 行为逐条一致（P6 双通道）/ 真实多 dex fixture 全绿巡检（F9 矩阵现实回归） |

### 本次合入内容

- **W1 能力**（`integrity.mbt`）：遍历 `entries()`，逐条目解压并核对尺寸与 CRC-32，返回不中断的值化结论；条目级失败（坏 CRC/尺寸/不可解压）值化为 `ok=false` + `error`，不中断其余条目、**不新增错误变体**；目录条目（名以 `/` 结尾）跳过；内存即查即弃。
- **API 落地说明**：dev-plan W1 草案的 `raise ApkError` 按实现实情省略——中央目录索引在 `open` 时已完成结构校验，无独立「容器级失败」路径；声明不触发的 raise 会被 `moon check --deny-warn` 判为 unused-error-type 警告，故函数**不声明 raise**（文档已注释此决策）。

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（103/103，含 4 个新增 W1 用例）/ `moon fmt --check` / `moon info` + mbti **纯加法 diff**（12 行纯增），全绿。

## 2026-11-17 — M2 工作包（W2 内存防线）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-17 |
| 工作包 | W2 解压炸弹内存防线（闭合 B8：限额提取 `entry_capped`，三分段预检拒绝） |
| 新增 pub 声明 | `pub fn Apk::entry_capped(Self, String, Int64) -> Bytes? raise ApkError` |
| 快照 diff 结论 | **纯加法**：mbti 新增 1 行 `entry_capped`，零 modify/delete |
| 测试增量 | `w2_memory_test.mbt`：T-W2-1a/b 伪造声明/膨胀比样本预检即拒 / T-W2-2 边界 ±1 字节 / T-W2-4 正常样本逐字节一致；`main_wbtest.mbt` 限额常量回归 |

### 本次合入内容

- **W2 能力**（`apk.mbt`）：新增 `Apk::entry_capped(name, limit)` 与内部 `extract_data_capped`，在 inflate 前按「声明尺寸 + DEFLATE 理论最大膨胀比 1032:1」双预检建立 sound 上界；预检通过后才解压并复核；超限一律返回 `None`（fail-closed，不产出部分数据）；解析错误仍 raise 既有 `ApkError`。
- **CLI 防线上移**（`cmd/main/main.mbt`）：`--entry`/`--all` 路径改经 `entry_capped(name, 256 MiB)` 限额提取，超限 stderr + 退出码 1；既有大小预检保留声明尺寸专属错误文案，新增预检拒绝文案（`（预检拒绝）`）用于膨胀比 / 解压后复核路径。
- **测试夹具扩展**（`apk_test.mbt`）：`ZSpec` 新增 `declared_size` / `compressed_size` 覆盖字段，支持伪造中央目录尺寸以构造 W2 样本。

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（109/109，含 6 个新增 W2 用例 + 1 个限额常量回归）/ `moon fmt --check` / `moon info` + mbti **纯加法 diff**（1 行纯增），全绿。

## 2026-11-17 — M3 工作包（W3 证书解析 + W7 黄金差分）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-17 |
| 工作包 | W3 X.509 证书结构解析 + W7 真实 `.so` 许可安全的黄金差分 |
| 新增 pub 声明 | `pub(all) struct CertificateInfo` + `pub fn parse_certificate(Bytes) -> CertificateInfo raise ApkError` + `pub fn Apk::certificate_infos(Self) -> Array[CertificateInfo] raise ApkError` |
| 快照 diff 结论 | **纯加法**：mbti 新增 1 struct + 2 fn（共 16 行纯增），零 modify/delete |
| 测试增量 | `cert_test.mbt`：T-W3-4 字段稳定性 / T-W3-2 畸形 DER 只 raise 不 panic / T-W3-3 v1 与 v2/v3 双通道去重；`w7_test.mbt`：T-W7-2 全链路黄金 + 便利函数通道；`gen_elf_fixtures.py` 确定性合成 ELF/APK |

### 本次合入内容

- **W3 能力**（`cert.mbt`）：X.509 证书结构解析——读取版本 / 序列号（hex）/ 颁发者与主体（RFC4514 CN/O/OU/C/ST/L）/ 有效期（UTCTime 2 位年份 ≥50→19xx、<50→20xx，输出 `YYYY-MM-DDTHH:MM:SSZ`）/ 签名与公钥算法 OID（点分十进制）/ 公钥位长（RSA 模数位长或 EC P-256/384/521 OID 映射）/ SHA-256 指纹（hex）。`Apk::certificate_infos` 遍历 `signatures()` 各方案的 `certificates`（v1 PKCS#7 与 v2/v3 signer certificates）按 DER 字节去重。畸形 DER 一律走既有 `ApkError::BadSigningBlock`，不新增错误变体。
- **W7 轨 A**（`gen_elf_fixtures.py` + `w7_test.mbt`）：手工字节构造结构完整的 ELF64/AArch64 动态库（ELF 头 + PT_DYNAMIC + DT_NEEDED/DT_HASH/DT_STRTAB/DT_SYMTAB + `Java_*` / `_kDart*` marker），确定性可复现；经程序化 ZIP 打入 `lib/arm64-v8a/`。测试做容器归类 → ELF 头交叉校验 → needed / jni_exports / dart_markers 的全链路黄金断言。哈希登记 `tests/ASSETS.md`。
- **W7 轨 B**（`tests/local_real_diff.py`，本地-only）：以 `llvm-readelf -d --dyn-symbols` 为 oracle 的真实 `.so` 差分脚本，SHA-256 门禁 + 退出码 78；**永不入仓库测试集**（样本许可红线），真实第三方样本只允许「工作区外本地路径 + 本表登记 + `#skip`」形态。
- **CLI**（`cmd/main/main.mbt`）：新增 `certs <apk> [--json]` 子命令（JSON + `CERT|` 记录行）；usage 文本同步更新。

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（120/120，含 11 个新增 M3 用例）/ `moon fmt --check` / `moon info` + mbti **纯加法 diff**（16 行纯增），全绿。

## 2026-11-17 — M4 工作包（W5 verity + W8 Dart 符号定位）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-17 |
| 工作包 | W5 verity 签名块结构解析 + W8 Dart 符号定位（仅识别） |
| 新增 pub 声明 | `pub(all) struct VerityInfo` + `pub fn Apk::verity(Self) -> VerityInfo? raise ApkError` + `pub(all) struct DartSnapshotRef` + `pub fn NativeLib::dart_snapshot_refs(Self) -> Array[DartSnapshotRef] raise ApkError` |
| 快照 diff 结论 | **纯加法**：mbti 新增 2 struct + 2 fn + 1 extend（共 24 行纯增），零 modify/delete |
| 测试增量 | `verity_test.mbt`：T-W5-1 无块→None / T-W5-4a/b 块识别+字段解析；`w8_test.mbt`：T-W8-1 W7 fixture 偏移对账 / T-W8-2 strip 不 panic / T-W8-3 无符号空数组（共 9 个用例） |

### 本次合入内容

- **W5 能力**（`verity.mbt`）：识别 APK Signing Block 中 ID `0x42726577` 的 verity 对齐块并尽力解析声明字段（version / hash_algorithm / block_size / salt / root_hash / tree_size）；此阶段树重算恒不执行（`tree_recomputed_ok` 恒 false），`#skip` 显式缺口（需 AOSP fs-verity Merkle 树布局核实后补）。**后续订正**：`verity_test.mbt` 的 T-W5-2/T-W5-3 两个空测试名虽含 `skip`，但既无 `#skip` 也无断言，不能作为树重算或篡改检测已通过的证据；真正树重算由 W5-后续 的 `Apk::verity_tree_check` 及独立测试交付，这两个占位用例所对应的证明状态仍应登记为**未证明**。
- **W8 能力**（`elf.mbt` §DartSnapshotRef）：把 `dart_markers` 的字节模式命中升级为符号定位——从 dynsym 读 st_value 偏移，从 section header table 判定节名（.rodata / .text 等）；无节头表（被 strip）时 `in_section` 为空串；只匹配 4 个 `_kDart*` 预设 marker；不做快照语义。
- **加法性 API**：不新增 `ApkError` 变体、不动旧字段；纯新增 struct + fn 落地。

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（129/129，含 9 个新增 M4 用例）/ `moon fmt --check` / `moon info` + mbti **纯加法 diff**（24 行纯增），全绿。

## 后续（预留登记位）

- W1 批量完整性报告 —— 已完成（M1）
- W2 内存防线 —— 已完成（M2）
- W4 v1 SHA-512 —— 已完成（M2）
- W3 证书解析 + W7 黄金差分 —— 已完成（M3）
- W5 verity + W8 Dart 符号定位 —— 已完成（M4）
- W6 公钥验签 —— 已完成（2026-11-18）：RSA 部分按方案 B（仅 RSA 降级）合入 M6-RSA-a/b/fix + M6-6 + W6-hardening-1..5；ECDSA P-256/P-384 经 W6-后续 里程碑 a/b/c 全量实现并接入 v2/v3/v3.1 与 v1（见下方小节）

### 2026-11-18 — W6 立项裁决落款（原「M5 启动」；仅 RSA 降级，方案 B）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | W6 公钥验签——立项裁决落款（纯文档，代码 0 diff） |
| 裁决 | 方案 B：仅 RSA；ECDSA P-256/P-384 挂起 #skip，`crypto_verified` 对 ECDSA 恒 false |
| 快照 diff | **零 diff**（纯文档/注释变更） |

- README §2 新增 2026-11-18 裁决行；§6 清理 arsc「未裁决去重」残留漂移；
- dev-plan 状态行 + W6 节头 + §4 里程碑表 + 风险/止损段全部更新为方案 B；
- 后续按 M6-RSA-a（合并 M6-1/2/4）→ M6-RSA-b（原 M6-5）→ M6-RSA-fix → M6-6（仅 RSA）逐里程碑合入（最终命名）。

### 2026-11-18 — M6-RSA-a（合并原 M6-1/2/4：大数+RSA PKCS#1 v1.5+v2/v3/v3.1 接入，公开入口落地）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | M6-RSA-a：纯 MoonBit 无符号大数 + RSA PKCS#1 v1.5 验签原语 + DigestInfo + v2/v3/v3.1 SPKI 提取验签 |
| 新增 pub 声明 | `pub(all) struct SignatureVerification`（scheme / structure_ok / digest_ok / crypto_verified / algo / detail）+ `pub fn Apk::verify_signatures(Self) -> Array[SignatureVerification] raise ApkError` |
| 快照 diff 结论 | **纯加法**：mbti 新增 1 struct + 1 fn（共 10 行纯增），零 modify/delete |
| 测试增量 | `bigint_wbtest.mbt`（142 个已知向量 + 边界：大数 add/sub/mul/mod/mod_pow/bit/cmp/hex/bytes 往返）+ `rsa_wbtest.mbt`（6 个：SHA-256/512 已知向量验签、篡改失败、错配摘要失败、不支持算法失败）+ `verify_wbtest.mbt`（8 个：v2/v3/v3.1 真验签通过、篡改失败、ECDSA fail-closed、`#skip` ECDSA 延后）+ `verify_test.mbt`（3 个：v1 fail-closed、无签名空数组、旧契约不变） |
| 实现文件 | `bigint.mbt`（无符号大数 limb 表示、add/sub/mul/mod/mod_pow/bit/cmp/be_bytes）+ `rsa.mbt`（RSA PKCS#1 v1.5 verify + DigestInfo + SPKI 公钥提取）+ `verify.mbt`（`SignatureVerification` + `verify_signatures` + signer extraction）+ `signature.mbt`（SigRecord 新增 value_off/value_len） |
| 聚合说明 | 因 `moon check --deny-warn` 的 `unused_value` 规则要求每个里程碑有非测试消费方，原 M6-1/2/4 三个纯内部里程碑合并为本档（公开入口 `verify_signatures` 为统一消费者）；范围不变，仅过程聚合 |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（156/156 全绿，1 个 `#skip` 不计入）/ `moon fmt --check` / `moon info` + mbti **纯加法 diff**（10 行纯增），全绿。

### 2026-11-18 — M6-RSA-b（v1 CMS SignedData signerInfo 验签）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | M6-RSA-b：v1（JAR 签名）PKCS#7 CMS SignedData 的 signerInfo RSA 签名值验证 |
| 新增 pub 声明 | **无**（内部实现；`verify_signatures` 已在 M6-RSA-a 公开） |
| 快照 diff 结论 | **零 diff**（纯内部加法，mbti 不变） |
| 测试增量 | `verify_wbtest.mbt` +3：v1 signedAttrs 路径真验签、v1 无 signedAttrs（签名覆盖内容）路径真验签、v1 篡改签名 fail-closed；`verify_test.mbt` 更新 1：真实 v1 样本按算法受支持性判定 |
| 实现文件 | `cms.mbt`（新增，~430 行）：ContentInfo/SignedData/SignerInfo DER 解析、`messageDigest` 属性比对、signedAttrs→SET OF 重编码（0xA0→0x31）、X.509 SPKI 提取、RSA 验签接线；`signature.mbt`（SigRecord 新增 `v1_block`）；`verify.mbt`（`verify_v1_crypto` 接 CMS） |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（159/159 全绿，1 个 `#skip` 不计入）/ `moon fmt --check` / `moon info` + mbti **零 diff**，全绿。

### 2026-11-18 — M6-RSA-fix（算法 ID 映射修正 + RSA-PSS + v3 signer 布局）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | 修正 v2/v3 签名算法 ID 映射（0x0101/0x0102 = RSA-PSS，0x0103/0x0104 = RSA-PKCS#1 v1.5）；新增 RSA-PSS（EMSA-PSS-VERIFY）验签；v3/v3.1 signer 的 min/max SDK 布局 |
| 新增 pub 声明 | **无**（纯内部修正） |
| 快照 diff 结论 | **零 diff** |
| 测试增量 | `rsa_wbtest.mbt` +1（PSS 已知向量 + 篡改/错配失败）；`verify_wbtest.mbt` 重生成合成 fixture（正确算法 ID）+4（PSS-SHA256、PSS-SHA512(2048-bit)、PKCS#1v15-SHA512、v3/v3.1 布局验证） |
| 修正原因 | 原实现把 0x0101 当作 PKCS#1 v1.5，导致真实 apksigner 样本（v2 默认 PSS）无法验签；对账 `fx-multidex-v2v3.apk` 暴露该缺陷。修正后真实样本 v2+v3 均 crypto_verified=true |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（163/163 全绿，`#skip` 不计入）/ `moon fmt --check` / `moon info` + mbti **零 diff**，全绿。

### 2026-11-18 — M6-6（apksigner oracle 差分 harness；本机无 SDK → 显式 SKIPPED）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | M6-6：`apksigner verify` oracle 差分 harness + CLI `verify` 子命令 |
| 新增 pub 声明 | **无**（CLI 子命令，非库 API） |
| 快照 diff 结论 | **零 diff** |
| oracle 状态 | 本机无 Android SDK build-tools（`apksigner`/`java` 均缺失）→ **当时显式 SKIPPED**（exit 78）。**后续 W6-hardening-3 已实跑真实 oracle（6/6 AGREE），以该节为准**。 |
| 自检结果 | `--self-test` 模式（无 oracle）：fx-multidex-v1 / fx-multidex-v2v3 / fx-multidex-unsigned 三件受控样本，库内结论与期望 3/3 一致（v1=v2=v3 crypto_verified=true，unsigned=无签名）。**真实 apksigner 生成样本在库内全数验签通过**，即 T-W6-2 的实证 |
| 实现文件 | `cmd/main/main.mbt`（`verify` 子命令：`VERIFY|scheme|structure_ok|digest_ok|crypto_verified|algo` 行式输出 + JSON）；`tests/apksigner_oracle_diff.py`（oracle 差分 runner：SDK 探测 / exit 78 SKIPPED / 三样本对账）；`verify_test.mbt`（T-W6-6a/b 显式 `#skip` + 契约测试升级为真实样本双方案断言） |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（163/163 全绿，`#skip` 不计入）/ `moon fmt --check` / `moon info` + mbti **零 diff**，全绿。

### 2026-11-18 — W6-hardening-1（新解析器畸形/位翻转回归语料）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | 把 W6 新解析路径纳入 L1 位翻转/畸形语料：签名块头与长度字段、CMS SignedData（`sd_len`/`sigs_len`/`rec_len`/signers 序列）、X.509 SPKI（`pk_len`/算法标识/非 RSA）、DER INTEGER 与大数输入、签名值长度 ≠ 模数长度 |
| 新增 pub 声明 | **无** |
| 快照 diff 结论 | **零 diff** |
| 实现文件 | `fixtures_malformed_test.mbt`（+198 行，真实样本重建 + 逐字节变异）、`verify_wbtest.mbt`（+296 行，白盒解析入口位翻转/截断） |
| 结论 | 未发现 panic；所有变异均落到 `raise ApkError` 或 `structure_ok=false` / `crypto_verified=false`。每个断言都先做未变异基线校准，防「全 false 假绿」 |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（172/172 全绿）/ `moon fmt --check` / `moon info` + mbti **零 diff**，全绿。

### 2026-11-18 — W6-hardening-2（模数规模上限 8192 位）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | RSA 验签入口（PKCS#1 / PSS / v1 CMS / v2-v3）对模数 bit 长设 8192 位硬上限；超限值化返回 `crypto_verified=false`，detail=`"key too large"`，**不新增 `ApkError` 变体**、不进入模幂 |
| 新增 pub 声明 | **无** |
| 快照 diff 结论 | **零 diff** |
| 实现文件 | `rsa.mbt`（`rsa_max_modulus_bits` + `rsa_key_too_large`）、`cms.mbt`（v1 signerInfo 入口守卫）、`verify.mbt`（v2/v3 signer 入口守卫）、`verify_wbtest.mbt` / `fixtures_malformed_test.mbt`（65544 位模数有界返回用例） |
| 威胁模型 | 闭合「攻击者可控模数无上限」导致的 DoS 面；用例完成即证明有界返回（不卡死） |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（174/174 全绿）/ `moon fmt --check` / `moon info` + mbti **零 diff**，全绿。

### 2026-11-18 — W6-hardening-3（真实 apksigner oracle 实跑）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | 安装 Android build-tools r34（便携 JDK17）后实跑 `tests/apksigner_oracle_diff.py`：3 件真 RSA（fx-multidex-v1 / tvshell-debug / oracle-rsa-v123）+ 3 件篡改（v2 签名、v2 证书、v1 MANIFEST 摘要），**6/6 AGREE** |
| 新增 pub 声明 | **无** |
| 快照 diff 结论 | **零 diff** |
| 发现并修复 | CLI `verify` 退出码此前只要求 `crypto_verified`，导致「MANIFEST 摘要被篡改但 signerInfo 签名完好」的 v1 APK 误判通过；已改为要求 `structure_ok && digest_ok && crypto_verified`，四组合单测钉住 |
| 样本口径 | oracle-rsa-v123 与 3 件篡改样本在 `%TEMP%` 临时生成、不入库；`fx-multidex-v2v3.apk` 缺 `META-INF/MANIFEST.MF`，apksigner 直接拒绝，仅做库内自一致校验 |
| 对账输出 | `compared=6 mismatches=0`（逐样本明细见提交 `f2d222c` commit message） |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（175/175 全绿）/ `moon fmt --check` / `moon info` + mbti **零 diff**，全绿。

### 2026-11-18 — W6-hardening-4（fixture 可复现性 + 资产账本）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | 固化 `tests/fixtures/gen_w6_fixtures.py`（仅标准库 + `cryptography`），可重生成 11 件 inline 样本（v1 ok/bad/noattr、v2 ok/bad、PSS-SHA256/512、PKCS1-SHA512、v3、v3.1、ecdsa）；`tests/ASSETS.md` 登记每件样本 SHA-256 + 来源口径 |
| 新增 pub 声明 | **无** |
| 快照 diff 结论 | **零 diff** |
| 字节差异说明 | 旧 inline 由未入库的临时脚本与已丢失私钥生成，无法字节复现；重生成样本保持相同语义（方案/算法 ID/失败模式），断言未变，差异原因已写入提交 `206b834` message |
| 校验命令 | `python tests/fixtures/gen_w6_fixtures.py --check verify_wbtest.mbt` → 11/11 OK |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（175/175 全绿）/ `moon fmt --check` / `moon info` + mbti **零 diff**，全绿。

### 2026-11-18 — W6-hardening-5（安全敏感代码覆盖巡检 + 文档去漂移）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | `moon coverage` 巡检 `bigint.mbt` / `rsa.mbt` / `cms.mbt` / `verify.mbt`；补 v1 CMS 摘要 OID / messageDigest 属性 OID 同长变异、合成 CMS（证书公钥超限、signerInfos 缺失）、PSS/PKCS#1 填充畸形等最小测试；清理 CHANGELOG 中「M5 推进中」旧命名 |
| 新增 pub 声明 | **无** |
| 快照 diff 结论 | **零 diff** |
| 测试增量 | `fixtures_malformed_test.mbt` +1（合成 CMS：key too large / signerInfos 缺失）、`verify_wbtest.mbt` +1（OID 同长变异三出口）、`rsa_wbtest.mbt` +4（零模数/零指数、PKCS#1 填充畸形、PSS 结构畸形、SPKI 空 BIT STRING/零值） |
| 覆盖结论 | 四个文件剩余 5 行为**不可达防御分支**，已在 dev-plan §3.W6 逐条登记理由（`rsa.mbt:298/329`、`verify.mbt:59/63/111`）；`moon coverage analyze` 因 `cms.mbt` 解析失败不可用，改用 `moon coverage report -- -f caret` |
| 文档同步 | dev-plan §3.W6 增补加固记录 + 已知限制（PSS salt=hLen、向量非 FIPS/NIST、`--self-test` 非外部裁判）；test-system-design F12 行由「oracle SKIPPED」更新为「已实跑 6/6 AGREE」 |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（186/186 全绿，1 个 `#skip` 不计入）/ `moon fmt --check` / `moon info` + mbti **零 diff**，全绿。

### 2026-11-18 — 收口轮 P0（文档去漂移）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | 收口轮 P0：消除文档与代码的过期/冲突陈述（不做功能变更） |
| 新增 pub 声明 | **无** |
| 快照 diff 结论 | **零 diff** |
| 测试增量 | **无**（仅注释文案，`#skip` 计数不变） |
| 改动 | README §6：oracle 状态由「本机无 SDK → SKIPPED」更正为「2026-11-18 已实跑 build-tools r34 6/6 AGREE，属外部依赖不纳入常驻测试」；test-system-design §10 验收复选框按实况标注 L1 部分落地 / L4/L5/R 收口轮待建，§9 复验入口标注 cli_e2e.py 由收口轮 P1 落地；l1_property_test.mbt P5 `#skip` 理由由过期「W5 未落地 deferred to M2」更正为「W5 已于 M4 落地、P5 实现在白盒收口轮 P3」 |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（186/186 全绿，1 个 `#skip` 不计入）/ `moon fmt --check` / `moon info` + mbti **零 diff**，全绿。

### 2026-11-18 — 收口轮 P1（L4 CLI 端到端 E2E）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | 收口轮 P1：落地 L4 CLI 端到端 `tests/cli_e2e.py`（Python 标准库驱动 native 二进制） |
| 新增 pub 声明 | **无**（CLI 内部加固 + 测试脚本，`pkg.generated.mbti` 零 diff） |
| 快照 diff 结论 | **零 diff** |
| 脚本 | `tests/cli_e2e.py`：53/53 PASS（0 FAIL 0 SKIPPED），退出码矩阵 0/1/2、记录行/JSON 字段契约、`extract --entry/--all` 落盘哈希对 zipfile 独立引用、4 类恶意条目名（`../evil`、`/abs`、`a.txt`+`a.txt/A.txt`、`a.txt`+`A.txt`）写盘前整体拒绝、无 panic 断言 |
| CLI 加固（`cmd/main/main.mbt`） | ① `verify --json` 的 `scheme` 字段由未引用（`"scheme":v2`，非法 JSON）修正为 `json_escape`（合法 JSON）；② `extract --all` 预检新增大小写冲突（`a.txt`/`A.txt` 在大小写不敏感 FS 上覆盖）与目录前缀冲突（`a.txt` 文件 + `a.txt/A.txt` 子条目）整体拒绝，杜绝「部分写入后才失败」 |
| 验证命令 | `python tests/cli_e2e.py` → `cli_e2e: PASS=53 FAIL=0 SKIPPED=0 ALL PASS` |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（186/186 全绿，1 个 `#skip` 不计入）/ `moon fmt --check` / `moon info` + mbti **零 diff**，全绿。

### 2026-11-18 — 收口轮 P2（L5 元契约门禁）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | 收口轮 P2：落地 L5 三件工具——双目标等价 / 错误簿记 / 变异自检 |
| 新增 pub 声明 | **无**（纯脚本层，不触碰 MoonBit 源码，`pkg.generated.mbti` 零 diff） |
| 快照 diff 结论 | **零 diff** |
| 工具 | `tools/parity-check.ps1`（A6 双目标等价：wasm vs native 同一 fixture 集 CLI JSON 值输出逐字节 diff=0，12/12 PASS）；`tools/error-bookkeeping.ps1`（§6.2 与测试断言双向 grep，10/10 缺一即红）；`tools/mutation-sanity.ps1`（注入 3 类缺陷——跳过 CRC / 放行 `..` 条目名 / `signature_verified` 置 true，套件必须变红，try/finally 自动还原并复绿，工作区零残留） |
| 验证命令 | `powershell tools/parity-check.ps1` → PASS=12 mismatches=0；`powershell tools/error-bookkeeping.ps1` → 10/10 双向对齐；`powershell tools/mutation-sanity.ps1` → 3/3 缺陷均变红且还原复绿、工作区无残留 |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（186/186 全绿，1 个 `#skip` 不计入）/ `moon fmt --check` / `moon info` + mbti **零 diff**，全绿。

### 2026-11-18 — 收口轮 P3（L1/R 残余裁决）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | 收口轮 P3：P5 白盒落地（消除 L1 唯一 `#skip`）+ R 哈希门禁演示 + P1–P6 复盘点 |
| 新增 pub 声明 | **无**（`pkg.generated.mbti` 零 diff；P5 测试仅新增私有 `w_sig_rec_v2` 白盒辅助） |
| 快照 diff 结论 | **零 diff** |
| P5 | 签名块位移不变性由黑盒 `#skip` 转为白盒落地：`apk_wbtest.mbt`「whitebox: P5 signing-block shift invariance」。第一性原理澄清 `content_digest` 非字面位移不变量（section1 `[0,sb)` 随块起始平移而变、EOCD 副本 CD 偏移改写为新块起点，故摘要必然改变）；诚实断言四点——平移后随动重算摘要不同、`verify_v2` 对随动重算样本 `digest_ok=true`、对旧布局陈旧摘要套用平移布局 `digest_ok=false`（fail-closed）、三种情形 `signature_verified` 恒 false。对应 `l1_property_test.mbt` 的 P5 黑盒 `#skip` 块随实现同步移除 |
| R | `tests/local_real_diff.py` 哈希门禁演示一次：以未登记样本 `tests/fixtures/base.apk` 跑，`exit 78` 拒绝，消息含「未登记于 tests/ASSETS.md 白名单 → 拒绝」；因许可红线白名单当前为空，真实第三方 .so 差分结论从不进入 `moon test` 通过计数 |
| P1–P6 复盘点 | P1 bare-padding / P2 entry-reorder / P3 unrelated-append / P4 idempotence（`l1_property_test.mbt`）、P5 shift-invariance（`apk_wbtest.mbt`）、P6 dual-channel（`integrity_test.mbt`）全部落地且绿；剩余 `#skip` 均为文档化合法缺口（**本盘点时刻**：ECDSA 真验签、真实第三方 .so/oracle 差分、W5 树重算、畸形样本），共 8 个实际 `#skip` 测试块。**后续订正**：ECDSA 真验签已由 W6-后续 a/b/c 解除；W5-后续 虽已交付独立树重算实现，但 `verity_test.mbt` 的 T-W5-2/T-W5-3 空测试未使用 `#skip`、无断言，不能据此宣称这两个验收点通过，仍登记为**未证明**，不得写成「相应移除/改注」。 |
| 验证命令 | `moon test` → 187/187 全绿（较 P2 的 186 新增 1 个 P5 白盒用例）；`python tests/local_real_diff.py tests/fixtures/base.apk` → exit 78（哈希门禁拒绝未登记样本） |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（187/187 全绿，8 个 `#skip` 测试块显式单列不计入）/ `moon fmt --check` / `moon info` + mbti **零 diff**，全绿。

### 2026-11-18 — 后续立项草案登记（纯文档，ECDSA 真验签 + verity 树重算）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | 为两个文档化挂起缺口起草解除路径草案：W5-后续 verity 树重算、W6-后续 ECDSA P-256/P-384 真验签 |
| 新增 pub 声明 | **无**（纯文档，`pkg.generated.mbti` 零 diff） |
| 快照 diff 结论 | **零 diff** |
| 改动 | dev-plan §3.W5 验收后追加「W5-后续：verity 树重算落地草案」（前置依赖 = AOSP fs-verity 块内布局核实；未核实前不立项）；§3.W6 已知限制后追加「W6-后续：ECDSA P-256/P-384 真验签立项草案」（前提 = 决策层确认范围 + 纯自研 secp256r1/384r1 曲线原语）；§4 里程碑表末尾登记两条草案为「待裁决，未立项」 |
| 性质 | 草案不构成立项、不改任何代码/测试/`#skip`；仅把 `#skip` 缺口的解除路径、验收草案、风险止损、门禁现实成文，供后续裁决 |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（187/187 全绿）/ `moon fmt --check` / `moon info` + mbti **零 diff**，全绿。

### 2026-11-18 — W5-后续：fs-verity Merkle 树重算（从悬空缺口到闭合能力）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | W5-后续 verity 树重算：AOSP 布局核实 + fs-verity Merkle 根重算 + v2/v3 verity 摘要比对 |
| 新增 pub 声明 | `pub(all) struct VerityTreeCheck`（8 字段）+ `pub fn Apk::verity_tree_check(Self) -> VerityTreeCheck? raise ApkError` |
| 快照 diff 结论 | **纯加法**（mbti +20 行，0 modify/delete；改动文件 `apk_test.mbt` +44 `scheme_value_with_verity_digest` 私有 helper） |
| 前置核实 | 联网核对 AOSP `VerityBuilder.java` 确认：块 ID `0x42726577` 是 `VERITY_PADDING_BLOCK_ID`（填充），真实 verity 根在 v2/v3 signed data 的 `0x0421` digest（40B = root_hash[32] + source_len[8]）；按 AOSP apk-verity 变体（SHA-256、8B 零盐、4096 块、扣除签名块、EOCD 偏移改写）落地 |
| 新增文件 | `verity_tree.mbt`（277 行，fs-verity 源构造 + Merkle 根 + 公开入口）、`verity_tree_test.mbt`（黑盒 2 用例）、`verity_tree_wbtest.mbt`（白盒 5 用例，含端到端 `tree_recomputed_ok==true` + 篡改 fail-closed + 单/多块根交叉核对） |
| 交叉校验 | `docs/verify_verity_ref.py`（Python 1:1 对照，单块/多块/内部层均与 AOSP `calculateVerityLevelOffset` 一致）+ `docs/verify_verity_e2e.py`（端到端构造含真实根的 APK，自洽验证） |
| 风险消除 | 草案「最易重算通过但口径错误」风险通过 AOSP 源码核实 + 独立 Python 对照消除；`tree_recomputed_ok` 从既有 `VerityInfo` 恒 false 的人工钉死，转变为 `VerityTreeCheck` 的真断言 |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（211/211 全绿，+24 用例）/ `moon fmt --check` / `moon info` + mbti **纯加法 diff**（+20 行），全绿。

### 2026-11-18 — W6-后续 里程碑 a：ECDSA P-256/P-384 曲线原语

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | W6-后续 ECDSA 真验签·里程碑 a：secp256r1/secp384r1 曲线原语 + RFC 6979 向量（接入 v2/v3/v1 由里程碑 b/c 完成） |
| 新增 pub 声明 | `pub(all) enum EcCurve { P256 P384 Unknown }` + `pub fn ecdsa_verify_raw(EcCurve, String, ...) -> Bool` |
| 快照 diff 结论 | **纯加法**（mbti 新增 3 处纯增声明；改动文件仅 `ecdsa_test.mbt`、`ecdsa_wbtest.mbt` 为新增，`apk_test.mbt` 与 `verity_tree_wbtest.mbt` 为私有 helper 新增/修复） |
| 实现 | `ecdsa.mbt`（433 行）：域参数（NIST FIPS 186-4 / SEC 2）、费马模逆、模加/减/乘、Jacobian 坐标点加/双倍/标量点乘（1 次模逆 / scalar mul）、ECDSA 验签原语（r,s 越界检查 + 公钥曲线验证 + v==r 判等） |
| 向量 | 黑盒 `ecdsa_test.mbt` 6 用例：P-256/P-384 RFC 6979 A.2.5/A.2.6 真签名通过 + r 篡改 fail-closed + s 篡改 fail-closed + 未知曲线拒绝 + 畸形十六进制/空串不 panic + r=n 越界/坏公钥 fail-closed；白盒 `ecdsa_wbtest.mbt` 7 用例：域参数位长 + on-curve + 点乘 x·G==公钥（P-256/P-384）+ 1·G==G + 0·G==infinity + 模逆自反 + 真验签通过（P-256/P-384）+ r/s 篡改 + 边界 fail-closed |
| 门禁聚合 | `ecdsa_verify_raw` 本身即合法公开入口，承载内部曲线原语引用链，通过 `moon check --deny-warn` unused_value 门禁（随后由里程碑 b/c 接入 v2/v3/v1） |
| 性能 | Jacobian 坐标 + 费马模逆 |
| 里程碑 b/c | 见下方两节（已实现并接入调度链） |

### 门禁

`moon check --deny-warn` / `moon build` / `moon test` / `moon fmt --check` / `moon info` + mbti **纯加法 diff**（+20 行），全绿。

### 2026-11-18 — W6-后续 里程碑 b：ECDSA 接入 v2/v3/v3.1

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | W6-后续 ECDSA 真验签·里程碑 b：P-256/P-384 接入 v2/v3/v3.1 签名方案 |
| 新增 pub 声明 | **无**（复用既有 `ecdsa_verify_raw` 与内部原语；`.mbti` 零 diff） |
| 实现 | `ecdsa.mbt`（新增 `ec_public_key_from_spki` 解析 EC SPKI、`ec_sig_from_der` 解析 DER `SEQUENCE{INTEGER r, INTEGER s}`）；`verify.mbt` `verify_v2_signers` 在 RSA 解析失败后尝试 EC SPKI，支持 `0x0201`(SHA256withECDSA) / `0x0202`(SHA512withECDSA)，两者皆失败才 fail-closed |
| 向量 | `ecdsa_wbtest.mbt`：SPKI/DER 解析正反用例 + RFC 6979 A.2.5 向量走 v2 调度链端到端（`crypto_verified=true`）+ 非 EC SPKI/截断签名/篡改 r fail-closed |
| 门禁 | `moon check --deny-warn` / `moon fmt --check` 通过；`.mbti` 无漂移（git `be5aad9`） |

### 2026-11-18 — W6-后续 里程碑 c：ECDSA 接入 v1 CMS SignedData

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | W6-后续 ECDSA 真验签·里程碑 c：P-256/P-384 接入 v1 CMS SignedData signerInfo |
| 新增 pub 声明 | **无**（`.mbti` 零 diff） |
| 实现 | `cms.mbt` `cms_sig_alg_name` 识别 ecdsa-with-SHA256/SHA512（含 4.1 通配与 1.3.132.0.35 别名）置 `sig_alg=ECDSA`；`verify_v1_signer_info` 在 RSA SPKI 失败后尝试 EC SPKI，新增 ECDSA 分支（signedAttrs SET OF / .SF 内容），新增私有 `cms_ecdsa_verify` |
| 向量 | `cms_wbtest.mbt`：RFC 6979 A.2.5 向量手工装配 PKCS#7 走 v1 调度链（`crypto_verified=true`）+ DSA SPKI / RSA 密钥配 ECDSA / 截断 DER / 曲线不匹配 fail-closed |
| 门禁 | `moon check --deny-warn` / `moon fmt --check` 通过；`.mbti` 无漂移（git `d26d1ff`） |

### 2026-11-18 — W6-后续：修复 ECDSA 超长摘要截断口径

| 项 | 值 |
|---|---|
| 日期 | 2026-11-18 |
| 工作包 | W6-后续 ECDSA 修复：按曲线阶 n 位长截取哈希最左侧 n_bits 位（`ec_hash_to_e`） |
| 新增 pub 声明 | **无**（`.mbti` 零 diff） |
| 实现 | `ecdsa.mbt` 新增 `ec_hash_to_e`；`verify.mbt`/`cms.mbt` ECDSA 验签改用之，修复 SHA-512 摘要（如 P-384+`0x0202`）直接取模导致的验签假阴性 |
| 向量 | `ecdsa_wbtest.mbt` 覆盖 P-256/P-384 截断、前导零字节、短摘要不截断（git `1a7b732`） |

## 2026-11-30 — 验收整改：资产止损 / README 重写 / 内部一致性 / 证据内化

| 项 | 值 |
|---|---|
| 日期 | 2026-11-30 |
| 工作包 | WS-1 README 重写；WS-2 许可止损与资产门禁；WS-3 内部一致性；WS-5 证据内化与 CI 加固 |
| 新增 pub 声明 | **无**（纯文档 / 测试资产 / CI / 注释整改；`pkg.generated.mbti` 零 diff） |
| 快照 diff 结论 | 两处 `pkg.generated.mbti` 零 diff（纯注释与测试删除不改变公开 API） |
| 测试增量 | 221 → **220** 常驻通过（删除 2 个无断言占位、移除 4 个旧样本用例、新增 5 个组合签名用例；7 个显式 `#skip` 不计入） |

### 本次合入内容

- **WS-2 资产止损（P0，最高优先）**：移除 `tests/fixtures/tvshell-debug.apk`（21,208 B）与 `tvshell-debug.resources.arsc`（40 B）两个来源待核样本、`fixtures_test.mbt` 中 21,208 B 的内嵌字节块与对应 golden/用例、被跟踪的 0 字节 `final_test.txt`；`docs/2026-11-16-*` 中对该样本的表述改为受控自建口径。畸形输入用例改指受控自建 `fx-multidex-v1.apk` 并重校截断长度、中央目录偏移与 CRC 位置；arsc 空表用例改指 `base.apk` / 组合签名样本。
- **新增受控自建组合签名样本**：`tests/fixtures/fx-multidex-v1v2v3.apk`（5,601 B，SHA-256 `706a8d6ed1f028d751f7afad580aa73767236e6c1fd273eb7a56a91bf9d40308`），由 `tests/fixtures/gen_w6_fixtures.py` 纯 Python 标准库确定性合成（4 个内容条目 + v1 JAR 签名 + v2/v3 APK Signing Block，固定测试密钥自签固定证书）；新增容器冒烟、parse/sig 黄金、结构+摘要校验、公钥验签共 5 个用例（`fixtures_combined_test.mbt`）。
- **生成器去第三方依赖**：`gen_w6_fixtures.py` 改为纯标准库实现（固定测试证书作为确定性常量 + 手工 DER / PKCS#1 v1.5 / PSS 编码与模幂），11 个 inline 签名样本**逐字节不变**（`--check verify_wbtest.mbt` 全 OK），可在任意只装 Python 3 的环境（含 CI）重放；`gen_elf_fixtures.py` 增加 `generate()` 供资产门禁内存复算。
- **归属补齐（S2-3）**：新增 `NOTICE`（项目版权与 Apache-2.0、`bobzhang/zip@0.1.2` 归属、AOSP APK Signature 规范的 CC-BY-4.0 署名与链接、测试样本自研声明、`0.1.0` 撤回声明）；`LICENSE` 尾部模板占位符替换为真实版权行 `Copyright 2026 hnlyxiaobing`；重写 `tests/ASSETS.md` 为可复核账本（全部样本受控自建，附哈希、生成器与校验命令，删除「来源待核」口径）。
- **防复发资产门禁（S2-6）**：新增 `tools/check-assets.py`（纯标准库）：fixture 哈希与 `tests/ASSETS.md` 一致、`FIXTURE-BEGIN/END` 内嵌副本与文件样本逐字节一致、带生成器的样本可逐字节复现、无未登记的大型内嵌字节串、`moon package --list` 只含受版本控制文件且含 LICENSE/NOTICE、`moon.mod`/README/LICENSE/NOTICE 版本与版权口径一致。
- **WS-1 README 整篇重写**：删除开头 4 行杂乱状态引用、`关键设计决策` / `公开 API 索引` / `依赖、平台与许可` / `风险与未决` / `文档索引` 五个章节与指定删除句；新增「安装」（`moon add hnlyxiaobing/apk@0.1.1` + 冷检出必须先 `moon update`）、「五分钟上手（可复现示例）」（精确 JSON + EXIT 0）、库调用片段、命令行与本地复验、测试与 CI、发布；`moon.mod` 的 `readme` 改为 `README.md`，`README.mbt.md` 精简为指针，CI 中对已删除 README §2 的失效引用改为指向本文件。
- **WS-3 内部一致性**：`apk.mbt` 签名契约注释作用域化（`signatures()`/`signature_checks()` 只做结构+摘要；真公钥验签入口为 `Apk::verify_signatures()`）；`verity.mbt` 的「树重算」表述限定到 `VerityInfo::tree_recomputed_ok` 字段并指向 `Apk::verity_tree_check()`；`crypto.mbt` / `signature_test.mbt` 同步修正过时能力否定；删除 `verity_test.mbt` 的 `T-W5-2` / `T-W5-3` 两个既无 `#skip` 也无断言却计入通过数的占位测试；修正 CI 头注中「不等同于云上实跑」的过时注释。
- **WS-5 证据内化**：新增 `docs/ACCEPTANCE.md`（10 条验收逐条自证、场景与核心功能兑现表、加分项、三段测试口径、工具链留痕、发布记录与资产处置/残余风险披露、冻结留痕）；CI 新增 Gate 0（资产门禁）、native CLI 冒烟（`--json` 可解析）、`moon run examples --target native` 与 `python3 tests/cli_e2e.py`，全部串行。
- **新增 `examples/`**：`examples/basic.mbt` 演示 `Apk::open` → `entries()` / `manifest()` / `dex_files()` 的最小库调用，`moon run examples --target native` 输出 `entries: 2` / `manifest bytes: 2552` / `dex files: 0`，由 CI 冒烟背书。

### 门禁

`python tools/check-assets.py`（37 项全过）/ `moon check --deny-warn` / `moon build` / `moon test`（220/220，7 个显式 `#skip` 不计入）/ `moon fmt --check` / `moon info`（两处 mbti 零 diff）/ native CLI 冒烟 / `moon run examples --target native` / `python tests/cli_e2e.py`（PASS=53, FAIL=0）全部通过。

## 2026-11-30 — 0.1.1 发布 / 0.1.0 弃用 / 验收冻结留痕

| 项 | 值 |
|---|---|
| 日期 | 2026-11-30 |
| 工作包 | WS-2 S2-4 旧版弃用；WS-4 发布与下载复核；WS-6 最终复验与冻结 |
| 新增 pub 声明 | **无**（版本元数据、发布记录与门禁修复） |
| 发布源提交 | `77980ca284058156dd73a71a5b04d0735d84e558`（commit C），标签 `v0.1.1` |
| 发布包 | `hnlyxiaobing/apk@0.1.1`，78 个文件 / 313,400 B / SHA-256 `4391dd7e7cbab3f7ce3c02b303e43f6db669a55f12e8a43cd87eb359e506d233` |
| 下载复核 | `https://download.mooncakes.io/user/hnlyxiaobing/apk/0.1.1.zip` → HTTP 200，包内字节哈希与本地打包产物一致；包含 LICENSE / NOTICE / README / docs/ACCEPTANCE.md / tests/ASSETS.md，不含已移除样本 |
| 安装复核 | 干净临时项目中 `moon add hnlyxiaobing/apk@0.1.1` 成功，`moon check --deny-warn` EXIT 0 |

### 本次发布动作

- **旧版弃用（先于发布）**：`moon deprecate hnlyxiaobing/apk --reason "0.1.0 withdrawn: contained test fixtures with unverified provenance; use 0.1.1 or later"`，0.1.0 已被弃用；随后发布的 0.1.1 默认不受弃用影响。
- **发布**：在 P0 全部完成、门禁全绿、工作树洁净后，从提交 C（标签 `v0.1.1`）执行 `moon publish --dry-run`（Server status 202 Accepted）→ `moon publish`（Server status 200 OK）。
- **下载复核**：直接 GET 新包并解包核对文件清单与 SHA-256，不使用 HEAD 请求判断存在性（CDN 对 HEAD 返回 404 不代表包不存在）。
- **CI 修复（留痕提交 D）**：发布源 C 的首次云端 CI 在 Gate 0 失败——冷启动 runner 上 `moon package --list` 会把 `Downloading bobzhang/zip@0.1.2` 进度行输出到与清单相同的 stderr，被资产门禁误判为「未受版本控制的打包文件」。修复方式：`tools/check-assets.py` 增加固定进度前缀过滤（`Downloading` / `Using cached` / `Resolving` 等）与终端转义过滤，并抽出 `parse_package_list_output` 便于复核；门禁判据未放宽。该修复不改变发布包内容，包仍由 C 构建。
- **冻结**：最终 HEAD 为纯留痕提交 D（只含发布记录、冻结记录与 Gate 0 解析修复），`git status --short` 为空、HEAD == `origin/master`、云端 CI 全绿；master 冻结至验收结束。

## 2026-11-30 — 文档收敛：架构文档 + 脚本迁移（docs-only，0.1.2）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-30 |
| 工作包 | 文档维护：架构说明收敛 + 过程文档删除 + verity 交叉校验脚本迁移 |
| 新增 pub 声明 | **无**（纯文档 / 脚本迁移；`pkg.generated.mbti` 零 diff；`moon test` 220/220 计数不变） |
| 版本 | `0.1.2`（文档重组后重新发布，保持「发布包 = 快照」） |

### 变更明细

- **新增 `docs/ARCHITECTURE.md`**：一页式架构文档，整合原两份 2026-11-16 过程文档的现行有效内容——定位与六条正确性断言（A1–A6）、设计不变量（API 冻结 / 语义防火墙 / 依赖冻结 / 边界纯净 / 许可红线 / 门禁）、分层与模块地图、公开 API 与语义契约、关键算法口径（ZIP 与内存防线 / APK 签名 / fs-verity）、测试体系（L0–L5 + R、fixture 四类与许可红线、恒等式与元契约、当前计数）、构建与 CI 复验入口、文档维护规则。
- **删除两份过程文档**：`docs/2026-11-16-container-trust-dev-plan.md`、`docs/2026-11-16-test-system-design.md`；其工作包编号（W1–W9、T-W*）作为**历史编号**保留在源码注释与本 CHANGELOG 旧条目中，语义以 `docs/ARCHITECTURE.md` 为准。
- **脚本迁移**：`docs/verify_verity_ref.py`、`docs/verify_verity_e2e.py` → `tools/`（`git mv`，内容不变；移动后实跑均通过：Python 参考对照与端到端自洽检查）。
- **引用清查与更新**：`apk.mbt`、`elf.mbt`、`apk_test.mbt`、`fixtures_test.mbt`、`integrity_test.mbt`、`l1_property_test.mbt`、`w2_memory_test.mbt` 中的文档引用改指 `docs/ARCHITECTURE.md`；`README.md` 增加架构文档入口；`docs/ACCEPTANCE.md` 的脚本路径与版本口径同步；`tools/check-assets.py` 把 `docs/ARCHITECTURE.md` 列入必备打包文件，并把 `2026-11-16` 加入打包清单禁用模式（防过程文档回流）。
- **历史条目映射说明**：本文件 2026-11-16 ~ 2026-11-18 的旧条目中出现的「dev-plan」「test-system-design」及 `docs/verify_verity_*.py` 路径，分别指上述已删除 / 已迁移文件；旧条目保持原样不改写，现行内容见 `docs/ARCHITECTURE.md` 与 `tools/`。

### 门禁

`moon check --deny-warn` / `moon build` / `moon test`（220/220）/ `moon fmt --check` / `moon info`（两处 mbti 零 diff）/ native CLI / `examples` / `tests/cli_e2e.py`（PASS=53）/ `tools/check-assets.py`（含新增架构文档必备项）全部通过。

## 2026-11-30 — 0.1.2 发布（docs-only 重新发布）

| 项 | 值 |
|---|---|
| 日期 | 2026-11-30 |
| 工作包 | 架构文档收敛后的重新发布与冻结留痕（WS-4 同类流程） |
| 新增 pub 声明 | **无**（纯文档 / 脚本迁移；220/220 测试计数不变） |
| 发布源提交（C2） | `c16d7746fcdfe83a3a780430f721dd4cedad771a`，标签 `v0.1.2`（annotated tag 对象 `57420f3c450d1ff10d3f0f20711ec69817568604`） |
| 发布包 | `hnlyxiaobing/apk@0.1.2`：77 个文件 / 297,657 B / SHA-256 `f7409f79d6f82fc9b4f7fa3c9cb8a01f0a1a4a31d7f37194991eac6f2c0d31fc` |
| 下载复核 | `https://download.mooncakes.io/user/hnlyxiaobing/apk/0.1.2.zip` → HTTP 200；包内字节哈希与本地打包产物一致；含 `docs/ARCHITECTURE.md`，不含两份过程文档、`2026-11-16` 或 `tvshell` 残留 |
| 安装复核 | 干净临时项目中 `moon add hnlyxiaobing/apk@0.1.2` 成功，`moon check --deny-warn` EXIT 0 |
| 旧版状态 | `0.1.1` 保持可用（仅被 0.1.2 取代）；`0.1.0` 已弃用 |

### 动作

- 门禁全绿后从 C2（标签 `v0.1.2`）执行 `moon publish --dry-run`（202 Accepted）→ `moon publish`（200 OK）。
- 直接 GET 新包并解包核对清单与 SHA-256；不使用 HEAD 请求判断存在性（CDN 对 HEAD 返回 404 不代表包不存在）。
- 最终 HEAD 为纯留痕提交 E（只含本次发布与冻结记录），工作树洁净、HEAD == `origin/master`、云端 CI 全绿；master 冻结至验收结束。

### 当前状态

`moon test` 实测 **220/220** 全绿（2026-11-30 本机串行实测），另有 **7 个显式 `#skip`** 不计入通过数（口径见 `docs/ACCEPTANCE.md` §3）；`.mbti` 无漂移；`python tools/check-assets.py` 与 `python tests/cli_e2e.py` 全绿；当前发布版本 `0.1.2`（`0.1.1` 保持可用，`0.1.0` 已弃用）。

