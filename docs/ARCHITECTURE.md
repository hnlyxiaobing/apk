# apk 架构与测试体系

> 面向维护者与验收方的一页式架构说明：模块划分、设计不变量、关键算法口径、测试体系与验证入口。
> 只描述**当前**仓库的真实实现；历史演进见 [`CHANGELOG.md`](CHANGELOG.md)，逐条验收自证见 [`ACCEPTANCE.md`](ACCEPTANCE.md)。
> 原《容器信任与功能补齐开发文档》《测试系统设计》两份过程文档（2026-11-16）已收敛进本文件后删除。

---

## 1. 定位与正确性

`apk` 是一个**只读 APK（ZIP）容器解析库**，纯 MoonBit 实现，唯一第三方依赖是 `bobzhang/zip@0.1.2`（仅 deflate）。

数学形态是一个纯函数：`Bytes → (索引值, 原始字节, 校验结论) | ApkError`。它不持有设备、不执行输入、不产生副作用（CLI 写盘除外）。

三个预期使用场景：

- **逆向摸底**：`list --json` → `extract --entry`，一次拿到条目 / DEX / manifest / arsc / ABI 事实；
- **合规初筛**：`signatures` / `signature_checks` / `verify_signatures` / `certificate_infos` 值化输出，不中断整批处理；
- **取证提取**：`extract --all`，写盘前整体路径安全预检 + 单条目 256 MiB 上限。

「正确」不可约简为六条断言，测试体系逐条承载（见 §6）：

| # | 断言 | 含义 |
|---|---|---|
| A1 | 寻址忠实 | 索引与提取的字节 = 容器内真实字节；偏移/尺寸/顺序符合 ZIP 规范 |
| A2 | 完整性 fail-closed | 声明可校验项（CRC/尺寸/摘要/对齐）不一致必被报告；「未校验」绝不冒充「通过」 |
| A3 | 边界纯净 | 只输出 Bytes + 索引 + 结构事实，不产出下游语义结论，不加载/执行输入内容 |
| A4 | 输入安全 | 任意畸形/恶意字节：不 panic、不越界、内存有界、CLI 写盘不逃逸 `--out` |
| A5 | 契约稳定 | 公开 API、CLI 记录行/JSON、退出码 0/1/2 与文档一致；变更只加法 |
| A6 | 平台等价 | wasm 与 native 对同一输入产出相同的值与输出 |

## 2. 设计不变量（合入前必须满足）

1. **API 冻结 + 纯加法**：`pkg.generated.mbti` 是冻结基线，只允许新增 pub 项；不给既有 `pub(all)` struct 加字段；不新增 `ApkError` 变体（当前 10 个变体冻结）。失败尽量用**值字段**（`Bool` / 枚举 / `Option`）表达。
2. **语义防火墙**：`signatures()` / `signature_checks()` 只做**结构 + 摘要**；`SignatureInfo.verified` 为 `true` 当且仅当结构解析通过且本地可验证摘要一致（可为 `true`，但不是签名有效性结论），`SignatureCheck.signature_verified` 在 `signature_checks()` 视图中**恒为 false**。真公钥验签走独立入口 `verify_signatures()` → `SignatureVerification.crypto_verified`。
3. **依赖冻结**：只用 `bobzhang/zip@0.1.2` 的 deflate，不 fork / 不升级 / 不新增第三方依赖；SHA-256/512、大数、RSA、ECDSA、DER/ASN.1 全部纯 MoonBit 自研。
4. **边界纯净**：不解析 AXML/DEX 语义、不 import 其他工作区模块、不修改/重打包 APK、不写签名；ELF 只读侦察；`resources.arsc` 完整展开的语义归属外部 `axml` 库，本库实现冻结不再增强（API 冻结语义禁止删除，保留兼容）。
5. **许可红线**：任何第三方 APK / `.so` / 证书 / 模型**不入库**；真实样本只允许「仓库外路径 + 哈希登记 + 显式 `#skip`/可选脚本」形态；所有入库 fixture 受控自建，由 `tests/ASSETS.md` 与 `tools/check-assets.py` 绑定。
6. **门禁全绿**：`moon check --deny-warn` → `build` → `test` → `fmt --check` → `info` + 快照 diff；另有资产门禁、native 冒烟、`examples` 与 CLI E2E（见 §7）。

## 3. 分层与模块地图

| 层 | 文件 | 职责 |
|---|---|---|
| 容器层（唯一入口） | `apk.mbt` | `Apk::open` / `entries` / `entry` / `entry_capped`；EOCD、中央目录、local 头索引；解压 + CRC/尺寸校验；4B 对齐、ZIP64 拒绝；`ContainerIndex` trait |
| 批量巡检 | `integrity.mbt` | `Apk::integrity_checks()`：不中断的完整性巡检，条目级失败值化 |
| 密码学原语 | `crypto.mbt`、`bigint.mbt`、`rsa.mbt`、`ecdsa.mbt` | SHA-256/512；纯 MoonBit 无符号大数与模幂；RSA PKCS#1 v1.5 / PSS、ECDSA P-256/P-384 验签原语 |
| 签名结构 | `signature.mbt` | v1 / v2 / v3 / v3.1 结构解析 + 摘要校验（内容分块摘要、MANIFEST/.SF） |
| 验签与证书 | `verify.mbt`、`cms.mbt`、`cert.mbt` | 真公钥验签调度（v1 CMS signerInfo 与 v2/v3/v3.1 signer）；PKCS#7 解析；X.509 结构事实 |
| verity | `verity.mbt`、`verity_tree.mbt` | verity padding 块识别；fs-verity Merkle 根重算与 v2/v3/v3.1 verity 摘要比对 |
| 格式解析 | `arsc.mbt`、`elf.mbt` | `resources.arsc` 完整展开；ELF 只读侦察（needed / JNI 导出 / Dart marker / 符号偏移） |
| CLI | `cmd/main/main.mbt`、`cmd/main/util.mbt` | `apk-cli list/extract/certs/verify`；退出码 0/1/2；记录行与 `--json`；写盘安全 |
| 库样例 | `examples/basic.mbt` | `Apk::open` → `entries()` / `manifest()` / `dex_files()` 最小调用 |
| 测试资产 | `tests/fixtures/`（样本 + `gen_*.py`） | 受控自建 fixture 与确定性生成器 |
| 工具 | `tests/*.py`、`tools/*.py` / `tools/*.ps1` | CLI E2E、oracle 差分、真实样本 runner、资产门禁、L5 元契约、verity 交叉校验 |

依赖方向：`cmd/main` 与 `examples` 依赖根包；根包只依赖 `moonbitlang/core` 与 `bobzhang/zip/deflate`，无内部循环依赖。

## 4. 公开 API 与语义契约

- **容器**：`Apk::open` / `entries` / `entry` / `entry_capped` / `manifest` / `dex_files` / `native_libs` / `resource_table` / `resource_table_full` / `integrity_checks`。
- **签名**：`signatures`（结构+摘要）、`signature_checks`（逐项值化）、`verify_signatures`（真验签）、`certificate_infos`；独立入口 `ecdsa_verify_raw`、`parse_certificate`。
- **verity**：`verity()`（块识别，`tree_recomputed_ok` 恒 false）、`verity_tree_check()`（真树重算结论）。
- **错误模型**：10 类 `ApkError`（`UnexpectedEof` / `NotAZip` / `BadCentralDirectory` / `Zip64Unsupported` / `EntryNotFound` / `BadSigningBlock` / `UnsupportedSignatureScheme` / `BadAlignment` / `BadResourceTable` / `BadElf`）；解析失败 raise，条目级校验尽量值化；畸形输入不 panic。
- **CLI 契约**：退出码 `0`=成功 / `1`=解析或 IO 错误 / `2`=用法错误；记录行 `ENTR|` `DEX|` `MANI|` `ARSC|` `LIB|` `EXTR|` `CERT|` `VERIFY|`；`--json` 单行、字段名只增不改。

## 5. 关键算法口径（易错点）

### 5.1 ZIP 与完整性

- 数据区偏移 = `local_header_off + 30 + local 文件名长 + local 扩展域长`；`is_aligned` 校验 4 字节对齐；aapt2 裸填充兼容；ZIP64 一律拒绝。
- 解压后必须同时通过：CRC32、声明尺寸 vs 实际尺寸、压缩方法白名单（`0`=stored / `8`=deflate）；不一致 fail-closed。
- **内存防线**：DEFLATE 理论最大膨胀比约 **1032:1**；`entry_capped` 在 inflate 之前做「声明尺寸 + `compressed_size × 1032` 上界」双重预检，超限直接返回 `None`（不解压）。CLI 单条目上限 **256 MiB**；`extract --all` 写盘前整体预检并拒绝不安全条目名（绝对路径、`..`、反斜杠、盘符、控制字符、大小写/目录前缀冲突）。

### 5.2 APK 签名

- **v1 JAR**：`META-INF/MANIFEST.MF` 条目 SHA-256/SHA-512 摘要 + `.SF` 对 MANIFEST 的摘要 + PKCS#7 证书提取；真验签校验 CMS signerInfo 签名值（signedAttrs SET OF / `.SF` 内容）。
- **v2 / v3 / v3.1**：APK Signing Block 方案 ID `0x7109871a` / `0xf05368c0` / `0x1b93ad61`。内容摘要按三区段计算：条目区 `[0, signing_block_start)`、中央目录、EOCD（其「中央目录偏移」字段改写为签名块起始偏移）；每 1 MiB 切片，chunk digest = `SHA(0xa5 || chunk_len_u32le || chunk)`，外层 = `SHA(0x5a || chunk_count_u32le || chunk_digests)`。
- **签名值**：RSA PKCS#1 v1.5 / RSA-PSS（salt 长度 = hLen，Android 口径）、ECDSA P-256/P-384；签名算法 ID 与内容摘要 ID 分离识别；RSA 模数硬上限 **8192 位**，超限 fail-closed 且不进入模幂。
- **verity**：APK Signing Block 中 ID `0x42726577` 是 AOSP 的 verity **padding** 块（不承载 Merkle 参数）。真正的 fs-verity 根位于 v2/v3/v3.1 **signed data 的 verity 内容摘要**（算法 ID `0x0421`/`0x0423`/`0x0425`，40 字节 = `root_hash[32] || source_len(int64 LE)`）。树口径：SHA-256、8 字节全零 salt、4096 字节块、apk-verity 变体（源 = APK 字节扣除签名块区间，EOCD 中央目录偏移改写为块偏移）；叶子层逐块加盐哈希、逐层聚合至 ≤4096 字节，根 = `SHA256(salt || 零填充顶层)`。

### 5.3 边界语义

- `resources.arsc` 完整展开实现自 2026-11-16 起冻结，语义归属外部 `axml` 库；跨库一致性差分由外部组合层承担。
- ELF 只读侦察：**不做**反汇编 / 符号执行 / 重定位展开 / ELF 装载 / Dart 快照对象图或指令表；`dart_markers` / `dart_snapshot_refs` 只是字节级识别，不得据此断言任何 Dart 语义。

## 6. 测试体系

### 6.1 分层

```text
L0 单元与程序化 fixture  每个 pub fn 的行为样例（测试代码内 builder）
L1 性质与变异            变形律 / 位翻转 / 边界值 / 截断扫描（A1/A2/A4 主力）
L2 受控黄金差分          入库 fixture + 逐字段黄金记录
L3 外部 oracle 差分      aapt2 / apksigner / unzip / llvm-readelf（本地可选，SKIPPED 纪律）
L4 CLI 场景 E2E          三场景 + 安全拒绝语料 + 退出码矩阵
L5 元契约门禁            mbti 快照 / 错误变体簿记 / wasm-native 等价 / 变异自检
R  真实样本本地 runner   仓库外样本 + SHA-256 门禁 + 显式 SKIPPED
```

### 6.2 fixture 体系与许可红线

| 类 | 形态 | 入库 | 现状 |
|---|---|---|---|
| F-A 程序化构造 | 测试代码内字节 builder（`build_zip`/`ZSpec`、合成 ELF、手写 MANIFEST/.SF） | 是（代码） | 随本仓库 Apache-2.0 |
| F-B 受控文件 fixture | `tests/fixtures/*.apk`、`*.so` | 是 | 哈希登记于 `tests/ASSETS.md` |
| F-C 生成器资产 | `tests/fixtures/gen_elf_fixtures.py`、`gen_w6_fixtures.py` 的确定性输出 | 是 | 纯 Python 标准库可逐字节复现 |
| F-D 真实第三方样本 | 仓库外本地路径 | **否（红线）** | 只允许一次性只读冒烟；永不入库、不进 CI/发布包 |

纪律：任何 fixture 变更须同步更新哈希、内嵌副本与黄金记录；`tools/check-assets.py` 在 CI 校验（见 §7）。

### 6.3 恒等式与元契约

- `signature_checks()[*].signature_verified == false`（全路径恒成立）；
- `signatures()[*].verified == true ⇒ structure_ok && digest_ok`；
- `integrity_checks()[*].ok == true ⇒ entry(name) 成功且 CRC/尺寸一致`；
- 快照门禁：`moon info` 后 `.mbti` 只允许纯加法 diff；
- L5 脚本：`tools/parity-check.ps1`（wasm/native 等价）、`tools/error-bookkeeping.ps1`（10 个错误变体覆盖簿记）、`tools/mutation-sanity.ps1`（变异自检：注入 3 类缺陷后套件必须变红）；执行记录见 `CHANGELOG.md`。

### 6.4 当前测试口径

- `moon test`：**220 passed / 0 failed**（2026-11-30 实测）；另有 **7 个显式 `#skip`**，不计入通过数；
- `python tests/cli_e2e.py`：PASS=53 / FAIL=0；
- `python tools/check-assets.py`：37 项检查全过；
- 逐条 skip 理由与等价覆盖、三段口径明细见 [`ACCEPTANCE.md`](ACCEPTANCE.md) §3。

## 7. 构建、CI 与复验入口

CI 定义在 `.github/workflows/ci.yml`（`ubuntu-latest`，全部串行，任一非 0 即失败）：

```text
Gate 0  python3 tools/check-assets.py        # 资产/打包清单/版本口径门禁
Gate 1  moon check --deny-warn
Gate 2  moon build
Gate 3  moon test
Gate 4  moon fmt --check
Gate 5  moon info && git diff --exit-code -- pkg.generated.mbti cmd/main/pkg.generated.mbti examples/pkg.generated.mbti
增强    native CLI 冒烟（list --json 可解析）+ moon run examples --target native + python3 tests/cli_e2e.py
```

工具链安装官方 `latest`（官方 CDN 只分发 latest）；不锁版本、不加最低版本断言，门禁不报错即通过。

本地复验（仓库根目录，串行执行）：

```bash
moon check --deny-warn && moon build && moon test && moon fmt --check && moon info
git diff --exit-code -- pkg.generated.mbti cmd/main/pkg.generated.mbti
moon run cmd/main --target native -- list tests/fixtures/base.apk --json
moon run examples --target native
python tests/cli_e2e.py
python tools/check-assets.py
```

## 8. 文档与维护规则

| 文档 | 职责 |
|---|---|
| `docs/ARCHITECTURE.md`（本文件） | 架构、设计不变量、关键口径、测试体系 |
| `docs/ACCEPTANCE.md` | 验收逐条自证、发布与冻结留痕 |
| `docs/CHANGELOG.md` | 每次变更簿记（日期 / 范围 / API 快照 / 测试增量 / 门禁） |
| `tests/ASSETS.md` | fixture 哈希与许可账本 |
| `README.md` / `NOTICE` / `LICENSE` | 对外说明、第三方归属、许可 |

维护规则：

1. 新增 pub API ⇒ 同提交附 L0 样例（必要时 L1 性质）+ CHANGELOG 登记 + `.mbti` 纯加法 diff；无测试的 API 不合入。
2. 新增解析路径 ⇒ 必须进入畸形/截断语料，且只允许 `ApkError`，不允许 panic。
3. fixture 哈希变更 ⇒ `tests/ASSETS.md`、内嵌副本与黄金记录同提交更新；禁止只改黄金不改哈希。
4. 任何「通过」表述须可复验：命令 + 日期 + 计数；`SKIPPED` 永远单列，不冒充通过。
5. 本文件与源码注释中的路径必须指向仓库内真实存在的文件；文档之间不引用仓库外材料。
