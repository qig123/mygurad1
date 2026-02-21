# Android 一代加固 Demo（单 dex 版）

这个仓库是一个用于学习 Android 一代加固流程的可运行 demo。核心思路是：

- 使用 **Shell APK** 作为壳
- 将 **Original APK 的 classes.dex** 加密后拼接到壳的 classes.dex 末尾
- 运行时壳解密并加载 payload dex，启动原始 Activity

> 注意：本 demo 为教学用途，未覆盖真实商用加固的完整能力（多 dex、资源合并、反调试等）。

## 项目结构

- `original-app/`：被保护的原始应用（单 dex）
- `shell-app/`：壳应用（负责解密、加载）
- `packer/`：打包工具（合并 dex、对齐、签名）

## 环境要求

- Windows + Android Studio
- 已安装 Android SDK & Build Tools
- Java 8+（本项目使用 JDK 21 也可）
- Android 设备或模拟器（建议 Android 14+ / Android 16）

## 运行步骤

### 1) 构建 Original App 与 Shell App

在 Android Studio 分别打开并构建：

- `original-app` -> Build APK(s)
- `shell-app` -> Build APK(s)

生成路径：

- `original-app/app/build/outputs/apk/debug/app-debug.apk`
- `shell-app/app/build/outputs/apk/debug/app-debug.apk`

### 2) 运行 packer 生成加固 APK

在仓库根目录运行：

```powershell
java -cp .\packer\build\classes\java\main com.example.packer.PackerMain `
  .\shell-app\app\build\outputs\apk\debug\app-debug.apk `
  .\original-app\app\build\outputs\apk\debug\app-debug.apk `
  .\protected.apk
```

产物：

- `protected-aligned.apk`
- `protected-signed.apk`

### 3) 安装与运行

```powershell
adb uninstall com.example.shell
adb install -t protected-signed.apk
```

启动后应看到：

```
Original Activity OK
```

## 已知限制

- **仅支持单 dex**（original 必须为单 dex）
- **资源未合并**（original 的 XML 资源无法正常使用）
- **仅教学用途**，未覆盖商业加固对抗需求

## 排错建议

- 确保使用 `outputs/apk/debug` 下的 APK，不要用 `intermediates`
- 若界面显示 Shell 而不是 Original，请检查 payload 是否加载成功（Logcat 搜索 `DexPayloadLoader`）
- 若安装失败，确认使用的是 `protected-signed.apk`

---

如果你想继续扩展（多 dex、资源合并、反调试），可在此基础上迭代。