///|
/// 库调用最小样例：把 `apk` 当库用，读取仓库自带样本并打印容器事实。
///
/// 运行（仓库根目录）：
///   moon run examples --target native
///
/// 预期输出：
///   entries: 2
///   manifest bytes: 2552
///   dex files: 0
///
/// 主可运行示例仍是 CLI（`moon run cmd/main --target native -- list ... --json`）；
/// 本样例用于演示 `Apk::open` → `entries()` / `manifest()` / `dex_files()` 的最小调用路径，
/// 并由 CI 冒烟长期背书。
async fn main {
  try {
    let bytes = @fs.read_binary("tests/fixtures/base.apk")
    let a = @apk.Apk::open(bytes)
    println("entries: \{a.entries().length()}")
    println("manifest bytes: \{a.manifest().raw.length()}")
    println("dex files: \{a.dex_files().length()}")
  } catch {
    e => eprintln("error: \{e}")
  } noraise {
    _ => ()
  }
}
