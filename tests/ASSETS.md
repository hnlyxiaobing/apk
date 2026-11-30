# tests/ASSETS.md — fixture 哈希登记与许可账本

> 本文件登记 `tests/fixtures/` 下全部二进制样本与测试源码内嵌样本的 SHA-256，作为黄金记录与许可红线的账本。
> 建立：2026-11-16 ｜ 最近复核：2026-11-30 ｜ 校验命令：`python tools/check-assets.py`（CI Gate 0）。
> 纪律：**本仓库全部 fixture 均为受控自建**（项目用 Android build-tools 受控构建，或由本仓库生成器确定性合成），
> 不含任何第三方 APK / 二进制 / 证书；新增二进制样本必须同时提供生成器或逐字节可复现依据与权利声明，
> 否则不入库、不随分发。任何 fixture 变更须同步更新本表哈希与内嵌字节，禁止只改黄金不改哈希。

## 1. 独立文件样本（`tests/fixtures/*.apk`、`*.so`）

| 文件名 | SHA-256 | 大小 (B) | 来源口径 | 生成 / 复核 |
|---|---|---|---|---|
| `base.apk` | `d5824d09a5e9e3d6109d9298e72a9887566d35b9a8f89a56de124d53af0a94c3` | 1179 | 受控自建 | 项目用 Android build-tools 受控构建；哈希 + 内嵌字节双绑定 |
| `fx-multidex-unsigned.apk` | `a3578b414cfc15bed61c999b30e185d5c2ae1385924b818fdc3f57db257fa2e7` | 6058 | 受控自建 | 项目用 Android build-tools 受控构建；哈希 + 内嵌字节双绑定 |
| `fx-multidex-v1.apk` | `a046c50eaa5c654c6be8c892a3af1ce10a5818867b0a5a1b02151004e4a2fd72` | 8070 | 受控自建 | 项目用 Android build-tools 受控构建；哈希 + 内嵌字节双绑定 |
| `fx-multidex-v2v3.apk` | `e2a736c749636ea6f09172ed56eed43bd37dd6efa816ad48775e419a85b4eb2b` | 12550 | 受控自建 | 项目用 Android build-tools 受控构建；哈希 + 内嵌字节双绑定 |
| `fx-multidex-v1v2v3.apk` | `706a8d6ed1f028d751f7afad580aa73767236e6c1fd273eb7a56a91bf9d40308` | 5601 | 受控自建（纯标准库确定性合成） | `python tests/fixtures/gen_w6_fixtures.py --write-file-fixtures`；复核 `--check-file-fixtures` |
| `w7-arm64-v8a.so` | `b592662c7ff2744cbaa8392ed1a2de2616af0e6424958d4e3513e9d67e11118d` | 510 | 受控自建（纯 Python 确定性合成） | `python tests/fixtures/gen_elf_fixtures.py`（`tools/check-assets.py` 内存复算比对） |
| `w7-libs.apk` | `b9c3e80d2e6630e355febd33ab1e64ef8b26d3f1b3222cb1664b3e55c79c296b` | 798 | 受控自建（纯 Python 确定性合成） | `python tests/fixtures/gen_elf_fixtures.py`（`tools/check-assets.py` 内存复算比对） |

说明：`gen_w6_fixtures.py` 与 `gen_elf_fixtures.py` 均为**纯 Python 标准库**脚本，
可在只装 Python 3 的环境（含 CI）逐字节重放；生成器输出与上表哈希不一致即视为资产漂移，门禁失败。

## 2. W6 inline 签名样本（`verify_wbtest.mbt` 内嵌，11 件）

> 这些样本不是独立文件，而是以后缀十六进制内嵌在 `verify_wbtest.mbt` 的 `fixture_apk_*()` 中；
> 下表哈希对「字节串本身」计算，口径为内嵌字节。
> 生成器：`tests/fixtures/gen_w6_fixtures.py`（纯 Python 标准库，固定测试私钥 `TEST_KEY_PEM`，
> 确定性；PSS 使用固定 salt = hLen）。
> 校验命令：`python tests/fixtures/gen_w6_fixtures.py --check verify_wbtest.mbt`（逐字节一致才返回 0）。
> 来源口径：**受控自建**（Apache-2.0，可复现）。

| 名称（inline 函数） | SHA-256 | 大小 (B) |
|---|---|---|
| `fixture_apk_v2_ok` | `e55fced1cf9732a1fbc70c4dc36805f6a74095ee97317c9c246632cc15007554` | 1435 |
| `fixture_apk_v2_bad` | `4978a441c2c3bc0f9840bbd052d2e3c95d55ae0ee173dc30c3f83f11c2855eca` | 1435 |
| `fixture_apk_v2_pss256` | `487db2cddf45fa0c330b2a27d152f2c8ab01e771c758cc693a2bae8287f5cd4d` | 1435 |
| `fixture_apk_v2_pss512` | `b06a88065ed1f769af7855b90755c687d7d6f28ceb745e0f9e4a137d8b79b0e6` | 1467 |
| `fixture_apk_v2_sha512` | `b34d81a5cd394eba099f0f608432064ef02696ac5fe0bdde5e015529ed3ecdf6` | 1467 |
| `fixture_apk_v3_ok` | `37989ecb4b5275ca91683dfe8c60eee3ea95ebe67bdd59bbf0c13c2272796ba5` | 1443 |
| `fixture_apk_v31_ok` | `e1378c4de7bde5d8d0938f260b06575c189f28a71497874edf47ce350c75bcd2` | 1443 |
| `fixture_apk_ecdsa` | `b7546823180e5b890788f63b5f6d5ae6190a953191b9f9fd27ae70a8e6ae7d46` | 1307 |
| `fixture_apk_v1_ok` | `a9de89f18334742fbc929484380b41574016c1292e7570f48b667523177977c9` | 2102 |
| `fixture_apk_v1_bad` | `fc2446062b6a0564086ec846727faf77d0abab8c857abaf04079a225690d2a29` | 2102 |
| `fixture_apk_v1_noattr` | `a6ea6f4a2dabdb5af46d5b355a57a1e957bf8e8d33bd29f6a034c1b7c4f7abdc` | 1931 |

## 3. 源码内嵌的文件样本副本

| 内嵌位置 | 对应文件样本 | 要求 |
|---|---|---|
| `fixtures_test.mbt` 的 `FIXTURE-BEGIN/END` 块（`base.apk` / `fx-multidex-unsigned.apk` / `fx-multidex-v1.apk` / `fx-multidex-v2v3.apk`） | 同名列于 §1 | 内嵌字节与文件样本逐字节一致（`tools/check-assets.py` 校验） |
| `fixtures_combined_test.mbt` 的 `FIXTURE-BEGIN/END` 块 | `fx-multidex-v1v2v3.apk` | 同上 |
| `w7_test.mbt` 的 `w7_fixture_so()` | `w7-arm64-v8a.so` | 同上；生成器可逐字节复现 |
| `verify_wbtest.mbt` 的 `fixture_apk_*()` | 无独立文件（见 §2） | 生成器 `--check` 逐字节复现 |

## 4. 变更规则

1. 新增 fixture 必须先核对权利来源（默认只允许本项目自建），再登记哈希与内嵌字节，与黄金记录同提交。
2. 任何 fixture 字节变更（含重生成）须同步更新本表、内嵌字节与 golden；禁止只改黄金不改哈希。
3. 外部真实第三方样本**永不入库、不入 CI、不进发布包、不登记进本表**；如需一次性核对，只允许在仓库外路径只读运行并保留在仓库外。
4. `python tools/check-assets.py` 为资产与打包清单门禁（CI Gate 0）；它同时校验本表哈希、内嵌字节一致性、生成器可复现性与 `moon package --list` 清单洁癖。
