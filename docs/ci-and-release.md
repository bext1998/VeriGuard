# CI 與發佈流程

本文件說明 VeriGuard 的持續整合（CI）與打包／發佈基礎建設，以及在本機重現相同流程的方法。

## 工作流程一覽

| 檔案 | 觸發條件 | 內容 |
| --- | --- | --- |
| `.github/workflows/ci.yml` | push 到 `master`/`main`、任何 PR、手動 | rustfmt 檢查、clippy、版本一致性（`scripts/check-version.sh`）、`cargo build`、`cargo test`（Linux/macOS/Windows 三平台矩陣）、dsh 插件 Node 測試（Windows runner，測試使用 Windows 路徑語意）、Windows 獨立安裝器建置與 smoke test |
| `.github/workflows/release.yml` | push `v*` tag、手動指定 tag | 交叉編譯五個目標、產生壓縮檔 + SHA-256、建立 GitHub Release |

所有 workflow 只使用 `GITHUB_TOKEN`（`permissions: contents: read|write`），不需要額外 secrets。

## 本機重現 CI

```bash
# 格式與 lint（兩者都是阻擋性閘門）
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings

# 單元測試 + Red-Team 驗收套件
cargo test --all-targets --locked --no-fail-fast

# dsh 插件測試（需要先建置 debug binary）
cargo build --bin veriguard
cd plugins/dsh-veriguard
VERIGUARD_TEST_BIN="$(cd ../../ && pwd)/target/debug/veriguard" node --test "test/*.test.mjs"
```

Windows 上另可驗證獨立安裝器（`veriguard-setup.exe`，內嵌 `veriguard.exe`）：

```powershell
./scripts/build-installer.ps1
```

## 打包產物

每個目標會產生一個壓縮檔，內容固定為：

```
veriguard-<version>-<target>/
├── veriguard            # 主程式
├── veriguard-setup      # 獨立安裝精靈（內嵌同目標的 veriguard）
├── install.sh           # POSIX 安裝腳本（Windows 版為 install.ps1）
├── README.md
├── LICENSE
└── configs/
    ├── veriguard.example.toml
    └── CONTRACT.example.md
```

支援的目標：

| target | runner | 備註 |
| --- | --- | --- |
| `x86_64-unknown-linux-gnu` | ubuntu-latest | |
| `aarch64-unknown-linux-gnu` | ubuntu-latest | 需要 `gcc-aarch64-linux-gnu`，workflow 會自動安裝並設定 linker |
| `aarch64-apple-darwin` | macos-15 | Apple Silicon |
| `x86_64-apple-darwin` | macos-15 | Intel Mac（交叉編譯） |
| `x86_64-pc-windows-msvc` | windows-latest | zip 內含 `veriguard.exe` / `veriguard-setup.exe` |

### 本機打包單一目標

```bash
cargo build --release --locked --bin veriguard
VERIGUARD_EMBED_BIN="$PWD/target/release/veriguard" cargo build --release --locked --bin veriguard-setup
bash scripts/package-release.sh \
  --version 0.1.0 \
  --target "$(rustc -vV | sed -n 's/^host: //p')" \
  --bin target/release/veriguard \
  --setup-bin target/release/veriguard-setup
```

```powershell
cargo build --release --locked --bin veriguard
$env:VERIGUARD_EMBED_BIN = "$PWD\target\release\veriguard.exe"
cargo build --release --locked --bin veriguard-setup
./scripts/package-release.ps1 -Version 0.1.0 -Target x86_64-pc-windows-msvc `
  -Bin target/release/veriguard.exe -SetupBin target/release/veriguard-setup.exe
```

## 發佈流程

1. 確認版本號一致（見 issue「版本號不一致」）：`Cargo.toml`、`plugins/veriguard/**/plugin.json`、`plugins/dsh-veriguard/package.json`。
2. 建立並推送 tag：

   ```bash
   git tag -a v0.1.0 -m "VeriGuard v0.1.0"
   git push origin v0.1.0
   ```

3. `release.yml` 會建置五個目標、上傳壓縮檔與 `SHA256SUMS.txt`，並建立 GitHub Release（release notes 由 GitHub 自動彙整）。
4. 下載端驗證：

   ```bash
   sha256sum -c SHA256SUMS.txt
   ```

手動重跑（tag 已存在時）：`Actions → Release → Run workflow`，輸入 tag 名稱。

## 注意事項

- `veriguard-setup` 內嵌的 `veriguard` 二進位是在「建置時」決定的（`build.rs` 讀取 `VERIGUARD_EMBED_BIN`）。因此必須先建置 `veriguard`，再設定環境變數建置 `veriguard-setup`，否則安裝器會是「空殼」。
- Apple Silicon runner 交叉編譯 `x86_64-apple-darwin` 不需要額外 linker；`aarch64-unknown-linux-gnu` 則需要 `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER`。
- dsh 插件的測試以 `node:path` 的宿主語意撰寫（例如 `C:\project\src	rain.py` 只有在 Windows 才算絕對路徑），因此 `plugin-js` job 固定在 `windows-latest` 執行；若要在 Linux/macOS 也跑，需先把測試改成平台無關（見 issue）。
- 每個 job 都設了 `timeout-minutes`：卡住的工作會在時限內失敗，而不是吃掉 runner。
- clippy 是阻擋性閘門：CI 執行 `cargo clippy --all-targets --locked -- -D warnings`，任何新 warning 都會讓三平台建置失敗。本機提交前請先跑同一道命令（必要時 `cargo fmt --all` 先整理格式；`rustfmt.toml` 固定 edition 為 2021）。
