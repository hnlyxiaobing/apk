# apk · APK 容器解析（MoonBit）

把一个 Android 安装包（APK）读清楚：用 MoonBit，不需要解压、不需要安装、不需要联网。

## 它是干什么的

APK 本质上是一个 ZIP，但里面藏着不少 Android 自己的规矩：签名块、资源表、多个 dex、按 ABI 分目录的 `.so`。`apk` 做的事很单纯——把这份容器读成一份**可信的条目索引和原始字节**，交给上层的清单解析、代码分析工具去用。

我们希望它做到三件事：读得准（畸形文件报错而不是崩溃）、读得省（按名字惰性取字节，不整包解压）、边界清楚（不解析 AXML/DEX 语义，不修改 APK，不反编译）。这样别的项目可以只依赖这一层，安心往上搭东西。

模块划分、设计不变量与测试体系见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)；验收逐条自证见 [`docs/ACCEPTANCE.md`](docs/ACCEPTANCE.md)。

## 能做什么

- 按名字取条目、列出多 dex，兼容 aapt2 的裸对齐填充；遇到 ZIP64 直接拒绝。
- 解析 v1 / v2 / v3 / v3.1 签名块的结构与摘要；还能做真正的公钥验签（RSA PKCS#1 v1.5 / RSA-PSS、ECDSA P-256/P-384）、读取 X.509 证书信息、重算 fs-verity Merkle 根。
- 定位并取出 `AndroidManifest.xml`、`resources.arsc`、`classes*.dex` 的原始字节，完整展开资源表结构。
- 只读侦察 `lib/<abi>/*.so`：ELF 头、`DT_NEEDED`、`Java_*` 导出、Dart AOT 标记。
- 命令行 `apk-cli`：`list` / `extract` / `certs` / `verify`，支持 `--json`。

不做的事也说明白：不解析 AXML/DEX 语义、不做 Java 反编译、不写签名、不打包、不联网；`SignatureCheck.signature_verified` 恒为 `false`，它只存在于结构 + 摘要视图，**不代表签名有效**；`SignatureInfo.verified` 为 `true` 也只表示结构解析通过且本地可验证摘要一致，同样不等于验签通过。要看公钥验签结论请用 `verify` 子命令（`Apk::verify_signatures()`）。

## 安装

需要 MoonBit 工具链（`moonc` 不低于 `1.0.0-rc1`）。用 `moon version --all` 看一眼当前版本即可。

**作为库加到自己的项目：**

```bash
moon add hnlyxiaobing/apk@0.1.4
```

**从源码跑起来（冷检出必须先 `moon update` 同步依赖索引）：**

```bash
git clone https://github.com/hnlyxiaobing/apk.git
cd apk
moon update
moon build
moon test
```

mooncakes.io 上的包是 `hnlyxiaobing/apk`，和这个仓库是同一份代码。

## 五分钟上手（可复现示例）

仓库自带一个小样本 `tests/fixtures/base.apk`，不用另外准备 APK。在仓库根目录执行：

```bash
moon run cmd/main --target native -- list tests/fixtures/base.apk --json
```

预期输出：退出码 `0`，标准输出是**一行** JSON：

```json
{"tool":"apk-cli","apk":"tests/fixtures/base.apk","entries":[{"name":"AndroidManifest.xml","uncompressed_size":2552,"compressed_size":897,"crc32":680132942,"compression_method":8},{"name":"resources.arsc","uncompressed_size":40,"compressed_size":40,"crc32":322326539,"compression_method":0}],"dex":[],"manifest_bytes":2552,"resource_table_bytes":40,"abis":[]}
```

怎么算"复现成功"（EXIT 0）：上面这行 JSON 逐字一致（也可以 `... | python -m json.tool` 校验），并且 `moon test` 全绿。从头来一遍只要三步：`git clone` → `moon update` → 上面那条命令。

再试两个：

```bash
# 取单个条目到文件（退出码 0，输出 EXTR| 行）
moon run cmd/main --target native -- extract tests/fixtures/base.apk --entry resources.arsc --out resources.arsc

# 看三个签名方案的结构 / 摘要 / 公钥验签结论（自带 v1+v2+v3 组合签名样本）
# 输出三行 VERIFY|v1|... / VERIFY|v2|... / VERIFY|v3|...，全部 true 时退出码 0
moon run cmd/main --target native -- verify tests/fixtures/fx-multidex-v1v2v3.apk
```

把它当库用，最小的一段就是 [`examples/basic.mbt`](examples/basic.mbt)（`moon run examples --target native`）：

```moonbit
async fn main {
  let bytes = @fs.read_binary("tests/fixtures/base.apk")
  let a = @apk.Apk::open(bytes)
  println("entries: \{a.entries().length()}")
  println("manifest bytes: \{a.manifest().raw.length()}")
  println("dex files: \{a.dex_files().length()}")
}
```

预期输出：

```text
entries: 2
manifest bytes: 2552
dex files: 0
```

## 命令行与验证

| 命令 | 作用 |
|---|---|
| `list <apk> [--json]` | 列出条目、dex、manifest/arsc 字节数、ABI |
| `extract <apk> --entry <name> --out <file>` / `--all --out <dir>` | 按名取字节写盘；不安全条目名（绝对路径、`..`、反斜杠等）整体拒绝，单条目上限 256 MiB |
| `certs <apk> [--json]` | 证书结构信息（主体/颁发者/有效期/指纹，不验签） |
| `verify <apk> [--json]` | 结构/摘要检查 + 公钥验签结论；全部方案通过时退出码 0，否则 1 |

本地复验按这个顺序串行跑（并发跑 `moon` 命令会争用锁）：

```bash
moon check --deny-warn
moon build
moon test
moon fmt --check
moon info      # 之后三处 pkg.generated.mbti（根 / cmd/main / examples）不应有意外 diff
```

## 测试与持续集成

测试按功能成对组织（容器、arsc、签名、ELF、畸形输入、内存防线、CLI 端到端）。当前常驻测试 **224/224** 通过（2026-12-07 本机实测），另有 **7 个显式 `#skip`** 用例（真实第三方 `.so` 差分、外部 apksigner oracle、真机测试等），它们不计入通过数；测试口径三段（常驻通过 / 显式 skip 及等价覆盖 / 外部 oracle 可选人工验证）与逐条证据见 [`docs/ACCEPTANCE.md`](docs/ACCEPTANCE.md)。

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) 每次 push / PR 都会串行执行：资产门禁（`tools/check-assets.py`）、五道门禁（check / build / test / fmt / API 快照）、native CLI 冒烟、库示例与 `tests/cli_e2e.py`。CI 安装官方 latest 工具链，不锁版本。

## 发布

包在 mooncakes.io：`hnlyxiaobing/apk@0.1.4`，安装命令就是上面的 `moon add`。版本、对应提交与包哈希登记在 [`docs/ACCEPTANCE.md`](docs/ACCEPTANCE.md)；版本历史见 [`docs/CHANGELOG.md`](docs/CHANGELOG.md)。

---

Apache-2.0，见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。
