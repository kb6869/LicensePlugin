# LicensePlugin - 本地卡密验证插件

## 功能
- 纯本地验证（不连服务器）
- 机器码绑定
- 卡密激活 + 有效期检查
- 不抢 keyWindow，与 TG 插件不冲突

## 文件清单
```
LicensePlugin/
├── LicensePlugin.m      ← 插件源码
├── Makefile             ← 本地编译用 (Mac)
├── keygen_local.py      ← 卡密生成器 (Windows/Mac都能跑)
└── .github/workflows/build.yml  ← GitHub Actions 云端编译
```

## 编译方式（二选一）

### 方式1：GitHub Actions 云端编译（免费，推荐）

1. 注册 GitHub 账号
2. 新建仓库，上传所有文件
3. 等待自动编译（5分钟）
4. 下载编译产物 `LicensePlugin.dylib`

### 方式2：Mac 本地编译

```bash
cd LicensePlugin
make
```

## 部署到 IPA

1. 把 `LicensePlugin.dylib` 放进 `Payload/XCamera.app/Frameworks/`
2. 用签名工具（遗忘签名）注入主程序
3. 重签 IPA

## 使用流程

```
用户装App
  ↓
启动5秒后 → 弹窗显示机器码
  ↓
用户把机器码发给你
  ↓
你用 keygen_local.py 生成卡密
  ↓
用户输入卡密激活
  ↓
激活成功 → 3秒后弹窗关闭
  ↓
30天内不再弹窗
  ↓
到期后重新弹窗要求激活
```

## 生成卡密

```bash
# 需要用户的机器码 (弹窗上显示的)
python keygen_local.py "机器码" 5

# 输出示例:
#   XCAB-CDEF-GHIJ-KLMN
#   XCOP-1234-5678-9ABC
```

## 与 TG 插件的关系

```
TG插件:  负责时间定位欺骗 + 功能面板 (正常运行)
LicensePlugin:  负责卡密验证 (独立运行，不冲突)
```

**两个插件互不干扰：**
- TG 用自己的悬浮窗
- LicensePlugin 用全屏弹窗（modalPresentationFullScreen）
- LicensePlugin 延迟5秒启动（给 TG 留时间先初始化）

## 注意事项1

- SECRET_KEY 必须与 keygen_local.py 里的一致
- 卡密绑定机器码，换手机需要重新生成
- 默认有效期30天（可在 LicensePlugin.m 里改 CARD_DURATION_SECONDS）
