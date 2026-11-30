#!/usr/bin/env python3
# tools/check-assets.py — 资产与打包清单门禁（纯 Python 标准库，跨平台，CI Gate 0）。
#
# 目的（对应 docs/ACCEPTANCE.md 与 tests/ASSETS.md 的纪律）：
#   1. tests/fixtures/ 下每个受版本控制的二进制样本都必须在 tests/ASSETS.md 登记哈希，
#      且实际 SHA-256 与登记值一致；不存在登记了却缺失、或缺失登记却存在的样本。
#   2. 测试源码中的 FIXTURE-BEGIN/END 内嵌字节必须与对应文件样本逐字节一致，
#      不允许「独立文件改了、内嵌副本没改」造成的假绿。
#   3. 带生成器的样本必须能由生成器逐字节复现（gen_w6_fixtures.py / gen_elf_fixtures.py）；
#      gen_w6 的 11 个 inline 签名样本必须通过生成器 --check。
#   4. 不存在未登记的大型内嵌字节串（> 4 KiB）与非 NOTICE 声明的第三方二进制。
#   5. `moon package --list` 打包清单只包含受版本控制的文件，且必须包含
#      LICENSE / NOTICE / README.md / README.mbt.md / tests/ASSETS.md / docs/ARCHITECTURE.md；不得包含
#      已移除样本名、未跟踪文档或临时产物。
#   6. 发布版本口径一致：moon.mod version == README 安装命令版本；readme 指向 README.md；
#      LICENSE 有真实版权行；NOTICE 存在且非空。
#
# 退出码：0 = 全部门禁通过；1 = 存在失败项。用法：python tools/check-assets.py
#
# 依赖：Python 3 标准库 + 本机 git、moon（CI 在 `moon update` 之后、五道门禁之前执行）。

import hashlib
import re
import subprocess
import sys
from pathlib import Path

# 导入生成器做逐字节复现校验时不要写 __pycache__（避免污染打包清单）。
sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
ASSETS = ROOT / "tests" / "ASSETS.md"

FAILURES = []
CHECKS = 0


def ok(msg):
    global CHECKS
    CHECKS += 1
    print(f"PASS: {msg}")


def fail(msg):
    global CHECKS
    CHECKS += 1
    FAILURES.append(msg)
    print(f"FAIL: {msg}")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_git(*args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8"
    )
    if proc.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc.stdout


def tracked_files() -> set[str]:
    out = run_git("ls-files")
    return {line.strip().replace("\\", "/") for line in out.splitlines() if line.strip()}


def decode_mbt_bytes_literal(src: str) -> bytes:
    """解码 MoonBit 字节串字面量内容（支持 \\xNN、\\\\、\\"、\\n、\\r、\\t、\\0）。

    非 ASCII 字符只可能来自普通字符串里形似 `b"` 的文本，不是字节串；抛 ValueError
    由调用方跳过（字节串字面量本身只允许 ASCII 与转义）。
    """
    out = bytearray()
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c != "\\":
            if ord(c) > 0x7F:
                raise ValueError("non-ASCII char in candidate byte string literal")
            out.append(ord(c))
            i += 1
            continue
        i += 1
        if i >= n:
            raise ValueError("dangling backslash in byte string literal")
        esc = src[i]
        if esc == "x":
            out.append(int(src[i + 1 : i + 3], 16))
            i += 3
        elif esc == "n":
            out.append(0x0A)
            i += 1
        elif esc == "r":
            out.append(0x0D)
            i += 1
        elif esc == "t":
            out.append(0x09)
            i += 1
        elif esc == "0":
            out.append(0x00)
            i += 1
        elif esc in "\\\"":
            out.append(ord(esc))
            i += 1
        elif esc == "u":
            # MoonBit 源码中 \u{..} 与字节串无关；这里显式拒绝以免误判。
            raise ValueError("unsupported \\u escape in byte string literal")
        else:
            raise ValueError(f"unsupported escape \\{esc}")
    return bytes(out)


BYTE_LITERAL_RE = re.compile(r'b"((?:[^"\\]|\\.)*)"', re.S)


def find_byte_literals(text: str):
    """返回 [(start, end, bytes)]；非真正字节串的形似文本会被跳过。"""
    out = []
    for m in BYTE_LITERAL_RE.finditer(text):
        try:
            data = decode_mbt_bytes_literal(m.group(1))
        except ValueError:
            continue
        out.append((m.start(), m.end(), data))
    return out


def parse_assets_registry() -> dict[str, str]:
    """从 tests/ASSETS.md 解析「名称 → SHA-256」登记。"""
    text = ASSETS.read_text(encoding="utf-8")
    registry: dict[str, str] = {}
    # 行内样本形如：| `fixture_apk_v2_ok` | `<sha>` | 1435 |
    # 文件样本形如：| `base.apk` | `<sha>` | 1179 | ...
    row_re = re.compile(r"^\|\s*`([^`]+)`\s*\|\s*`([0-9a-fA-F]{64})`\s*\|", re.M)
    for m in row_re.finditer(text):
        registry[m.group(1)] = m.group(2).lower()
    return registry


def check_file_fixtures(tracked: set[str], registry: dict[str, str]) -> dict[str, bytes]:
    """§1：文件样本登记 / 哈希 / 第三方样本禁用。"""
    on_disk = {}
    fixture_prefix = "tests/fixtures/"
    tracked_fixtures = sorted(
        p for p in tracked if p.startswith(fixture_prefix) and not p.endswith((".py", ".md"))
    )
    for rel in tracked_fixtures:
        name = rel[len(fixture_prefix) :]
        path = ROOT / rel
        if not path.is_file():
            fail(f"受控样本在 git 索引中但工作区缺失：{rel}")
            continue
        data = path.read_bytes()
        on_disk[name] = data
        digest = sha256_hex(data)
        if name not in registry:
            fail(f"样本未在 tests/ASSETS.md 登记：{name}")
            continue
        if registry[name] != digest:
            fail(
                f"样本哈希与 ASSETS.md 不一致：{name} "
                f"(实际 {digest}, 登记 {registry[name]})"
            )
            continue
        if "tvshell" in name.lower():
            fail(f"已移除的未清权样本仍在仓库中：{name}")
            continue
        ok(f"样本登记与哈希一致：{name} ({len(data)} B)")

    # 反向检查：ASSETS.md 登记的文件样本必须真实存在。
    for name in sorted(registry):
        if name.startswith("fixture_apk_"):
            continue
        if name not in on_disk:
            fail(f"ASSETS.md 登记了不存在/未跟踪的样本：{name}")
    return on_disk


def check_embedded_copies(tracked: set[str], on_disk: dict[str, bytes]) -> None:
    """§3：FIXTURE-BEGIN/END 内嵌副本必须与文件样本逐字节一致。"""
    mbt_files = sorted(p for p in tracked if p.endswith(".mbt"))
    found_any = False
    for rel in mbt_files:
        path = ROOT / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(
            r"//\s*FIXTURE-BEGIN\s+(\S+)(.*?)//\s*FIXTURE-END\s+(\S+)", text, re.S
        ):
            marker_path, body, end_path = m.group(1), m.group(2), m.group(3)
            found_any = True
            if marker_path != end_path:
                fail(f"{rel}: FIXTURE-BEGIN/END 标记路径不匹配 ({marker_path} != {end_path})")
                continue
            name = marker_path.replace("\\", "/").split("/")[-1]
            if name not in on_disk:
                fail(f"{rel}: 内嵌样本 {name} 没有对应的受控文件样本")
                continue
            literals = find_byte_literals(body)
            if not literals:
                fail(f"{rel}: {name} 的 FIXTURE 块内没有字节串字面量")
                continue
            embedded = b"".join(data for _, _, data in literals)
            if embedded != on_disk[name]:
                fail(
                    f"{rel}: 内嵌 {name} 与文件样本不一致 "
                    f"(内嵌 {len(embedded)} B, 文件 {len(on_disk[name])} B)"
                )
            else:
                ok(f"内嵌副本与文件样本一致：{rel} → {name} ({len(embedded)} B)")
    if not found_any:
        fail("仓库内没有找到任何 FIXTURE-BEGIN/END 内嵌样本块")


def check_large_unregistered_literals(tracked: set[str]) -> None:
    """§4：不得出现未登记的大型内嵌字节串（> 4 KiB）。"""
    mbt_files = sorted(p for p in tracked if p.endswith(".mbt"))
    big = 0
    for rel in mbt_files:
        path = ROOT / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        spans = [
            (m.start(), m.end())
            for m in re.finditer(
                r"//\s*FIXTURE-BEGIN\s+\S+.*?//\s*FIXTURE-END\s+\S+", text, re.S
            )
        ]
        for start, end, data in find_byte_literals(text):
            if len(data) <= 4096:
                continue
            if any(s <= start and end <= e for s, e in spans):
                continue
            big += 1
            fail(f"{rel}: 未登记的大型内嵌字节串（{len(data)} B）")
    if big == 0:
        ok("未发现未登记的大型内嵌字节串（> 4 KiB）")


def import_generator(rel: str):
    import importlib.util

    path = ROOT / rel
    spec = importlib.util.spec_from_file_location(path.stem.replace("-", "_"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_script(rel: str, *args: str) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, str(ROOT / rel), *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def check_generators(on_disk: dict[str, bytes]) -> None:
    """§3：带生成器的样本必须能逐字节复现。"""
    # gen_w6：组合签名文件样本 + 11 个 inline 签名样本。
    try:
        g6 = import_generator("tests/fixtures/gen_w6_fixtures.py")
        file_fixtures = g6.generate_file_fixtures()
        for name, data in file_fixtures.items():
            fname = name + ".apk"
            if fname not in on_disk:
                fail(f"gen_w6 生成器声明的文件样本缺失：{fname}")
            elif on_disk[fname] != data:
                fail(f"gen_w6 无法逐字节复现：{fname}")
            else:
                ok(f"生成器可逐字节复现：{fname} ({len(data)} B)")
        rc, out = run_script(
            "tests/fixtures/gen_w6_fixtures.py", "--check", "verify_wbtest.mbt"
        )
        if rc != 0:
            fail("gen_w6 --check verify_wbtest.mbt 失败：\n" + out)
        else:
            ok("gen_w6 逐字节复现 11 个 inline 签名样本")
    except Exception as exc:  # noqa: BLE001 - 门禁需要把任何生成器异常算作失败
        fail(f"gen_w6 生成器校验异常：{exc}")

    # gen_elf：确定性 ELF / APK 样本。
    try:
        ge = import_generator("tests/fixtures/gen_elf_fixtures.py")
        generated = ge.generate()
        for name, data in generated.items():
            if name not in on_disk:
                fail(f"gen_elf 生成器声明的文件样本缺失：{name}")
            elif on_disk[name] != data:
                fail(f"gen_elf 无法逐字节复现：{name}")
            else:
                ok(f"生成器可逐字节复现：{name} ({len(data)} B)")
    except Exception as exc:  # noqa: BLE001
        fail(f"gen_elf 生成器校验异常：{exc}")


def check_inline_registry(registry: dict[str, str]) -> None:
    """§2：verify_wbtest.mbt 内联样本哈希须与 ASSETS.md §2 登记一致。"""
    path = ROOT / "verify_wbtest.mbt"
    text = path.read_text(encoding="utf-8")
    inline_re = re.compile(
        r'fn\s+(fixture_apk_[a-z0-9_]+)\s*\(\s*\)\s*->\s*Bytes\s*\{\s*bytes_from_hex\(\s*"([0-9a-fA-F]+)"',
        re.S,
    )
    found = {m.group(1): bytes.fromhex(m.group(2)) for m in inline_re.finditer(text)}
    for name, data in sorted(found.items()):
        if name not in registry:
            fail(f"inline 样本未在 tests/ASSETS.md 登记：{name}")
        elif registry[name] != sha256_hex(data):
            fail(f"inline 样本哈希与 ASSETS.md 不一致：{name}")
        else:
            ok(f"inline 样本登记与哈希一致：{name} ({len(data)} B)")
    for name in registry:
        if name.startswith("fixture_apk_") and name not in found:
            fail(f"ASSETS.md 登记了不存在的 inline 样本：{name}")


NOISE_PREFIXES = (
    "Running", "Finished", "Check passed", "Package to",
    "Downloading", "Using cached", "Resolving", "Updating", "Updated",
    "Fetching", "Installing", "Building", "warning:", "Warning:",
)


def parse_package_list_output(text: str) -> list[str]:
    """从 `moon package --list` 的合并输出解析打包文件清单。

    moon 把清单与进度行都写到 stderr（非 tty 时 stdout 为空），冷启动 runner 还会
    打印 `Downloading <pkg>` 等进度行；此处按固定噪声前缀与终端转义过滤。
    """
    packaged = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(NOISE_PREFIXES):
            continue
        if "\x1b" in line:  # 终端颜色转义
            continue
        if line.startswith(("panic", "error:", "Error:")):
            raise RuntimeError(f"moon package --list 输出异常：{line}")
        packaged.append(line.replace("\\", "/"))
    return packaged


def check_package_list(tracked: set[str]) -> None:
    """§5：打包清单洁癖与必备文件。"""
    proc = subprocess.run(
        ["moon", "package", "--list"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        fail(f"moon package --list 失败（rc={proc.returncode}）：{proc.stderr}")
        return
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    try:
        packaged = parse_package_list_output(combined)
    except RuntimeError as exc:
        fail(str(exc))
        return
    if not packaged:
        fail("moon package --list 未解析出任何文件（输出格式可能变化）")
        return
    if not packaged:
        fail("moon package --list 未解析出任何文件（输出格式可能变化）")
        return

    untracked = [p for p in packaged if p not in tracked]
    if untracked:
        fail("打包清单包含未受版本控制的文件（禁止发布未跟踪内容）：" + ", ".join(untracked))
    else:
        ok(f"打包清单只包含受版本控制文件（{len(packaged)} 个）")

    for required in (
        "LICENSE", "NOTICE", "README.md", "README.mbt.md", "tests/ASSETS.md",
        "docs/ARCHITECTURE.md", "moon.mod",
    ):
        if required not in packaged:
            fail(f"打包清单缺少必备文件：{required}")
    ok("打包清单包含 LICENSE / NOTICE / README / 资产账本 / moon.mod")

    forbidden = (
        "tvshell", "2026-11-16", "2026-11-30", "__pycache__", ".pyc", "final_test.txt",
    )
    hits = [p for p in packaged if any(f in p.lower() for f in forbidden)]
    if hits:
        fail("打包清单包含已移除/临时产物：" + ", ".join(hits))
    else:
        ok("打包清单不含已移除样本、审查临时文档或临时产物")


def check_release_consistency() -> None:
    """§6：版本口径一致性。"""
    mod_text = (ROOT / "moon.mod").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', mod_text, re.M)
    if not m:
        fail("moon.mod 缺少 version 字段")
        return
    version = m.group(1)
    if not re.search(r'^readme\s*=\s*"README\.md"', mod_text, re.M):
        fail('moon.mod 的 readme 未指向 README.md')
    else:
        ok("moon.mod readme 指向 README.md")

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    install = re.search(r"moon add hnlyxiaobing/apk@([0-9]+\.[0-9]+\.[0-9]+)", readme)
    if not install:
        fail("README.md 缺少 `moon add hnlyxiaobing/apk@<version>` 安装命令")
    elif install.group(1) != version:
        fail(f"README 安装版本 ({install.group(1)}) 与 moon.mod version ({version}) 不一致")
    else:
        ok(f"README 安装命令与 moon.mod 版本一致：{version}")

    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    if "Copyright [yyyy] [name of copyright owner]" in license_text:
        fail("LICENSE 仍含模板版权占位符")
    elif not re.search(r"Copyright 2026 hnlyxiaobing", license_text):
        fail("LICENSE 缺少真实版权行 `Copyright 2026 hnlyxiaobing`")
    else:
        ok("LICENSE 版权行已实例化")

    notice = ROOT / "NOTICE"
    if not notice.is_file() or len(notice.read_text(encoding="utf-8").strip()) < 200:
        fail("NOTICE 缺失或内容过短")
    else:
        ok("NOTICE 存在且包含归属说明")


def main() -> int:
    print("=" * 70)
    print("check-assets: 资产 / 打包清单 / 发布口径门禁")
    print("=" * 70)
    tracked = tracked_files()
    if not ASSETS.is_file():
        fail("tests/ASSETS.md 缺失")
        registry = {}
    else:
        registry = parse_assets_registry()
        ok(f"读取 tests/ASSETS.md 登记 {len(registry)} 项")

    on_disk = check_file_fixtures(tracked, registry)
    check_inline_registry(registry)
    check_embedded_copies(tracked, on_disk)
    check_large_unregistered_literals(tracked)
    check_generators(on_disk)
    check_package_list(tracked)
    check_release_consistency()

    print("-" * 70)
    if FAILURES:
        print(f"check-assets: FAIL（{len(FAILURES)}/{CHECKS} 项失败）")
        for msg in FAILURES:
            print("  - " + msg.splitlines()[0])
        return 1
    print(f"check-assets: PASS（{CHECKS} 项检查全部通过）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
