# NBAGC —— NBA 2K27 Arcade Edition Game Center 全量客户端绕过

目标：`com.2ksports.nba2k27arcade`（iOS 17.0+，arm64，主二进制 `cryptid=0` 已解密）
作用：把 Game Center 认证/身份签名/本地验签/App Attest/上报全部在客户端短路，游戏侧看到“已认证玩家 + 合法签名五元组”。

---

## 1. 目录

| 文件 | 说明 |
|---|---|
| `NBAGC.m` | 全部 hook 实现（ObjC runtime `method_setImplementation`） |
| `Makefile` | Theos tweak 构建 |
| `NBAGC.plist` | Theos filter，绑定 `com.2ksports.nba2k27arcade` |
| `build_clang.sh` | macOS 下不依赖 Theos 直编 `out/NBAGC.dylib`（arm64 + arm64e） |
| `inject_ipa.sh` | 注入 dylib 到 IPA + 提取原 entitlement + 重签 + 打包（macOS，含 `add_loadcmd.py` 回退） |
| `add_loadcmd.py` | 纯 Python Mach-O LC_LOAD_DYLIB 注入器（无第三方依赖，Windows 实测通过） |
| `repack_no_mac.py` | 纯 Python 在 Windows 直接注入 dylib + 重打 IPA（不重签，供 TrollStore/Sideloadly 用） |
| `.github/workflows/build_nbagc.yml` | GitHub Actions macOS 云编译 + 云注入，零本机工具出成品 IPA |

---

## 2. Hook 清单（对照主二进制反汇编）

| # | 类 / 方法 | 原实现地址 (vm) | 处理 |
|---|---|---|---|
| 1 | `+[GKLocalPlayer localPlayer]` | GameKit | 返回 `NBAGCFakeLocalPlayer.shared` |
| 2 | `+[GKLocalPlayer local]` | GameKit（主二进制 `generateAuthenticateSignature` / `VC setAuthenticateHandler` / `handleGenerateIdentity:` 走的是这个旧 API） | 同上 |
| 3 | 假对象 `-isAuthenticated` / `-alias` / `-teamPlayerID` / `-gamePlayerID` / `-scopedPlayerID` / `-isUnderage` / `-multiplayerGamingRestricted` 等 | — | 固定返回已认证 + 固定 ID |
| 4 | 假对象 `-setAuthenticateHandler:` | `0x1029353c4` / `0x1001acfc8` 调到这里 | 存 handler，主队列异步 `handler(nil, nil)` → 走 `handleAuthenticatePlayer:` 的成功分支 |
| 5 | 假对象 `-fetchItemsForIdentityVerificationSignature:` | `0x1029354e4` / `0x1001ad2dc` 调到这里 | 回 `(publicKeyURL, 256B signature, 8B salt, now, nil)` |
| 6 | `-[GAMECENTER_MANAGER doneGameCenterAuthentication:]` | `0x102935860` | 强制 `error = nil` 再调原实现；原实现 `cbz x2` 进成功分支：`localPlayer.isAuthenticated → alias → registerListener: → getUser:fromPlayer: → invokeEventCallback:@"GAMECENTER_LOGIN_..." withData:user` |
| 7 | `-[VCONLINE_GAMECENTER_MANAGER doneGameCenterAuthentication:]` | `0x1001ad40c` | 同上，强制 `error = nil` |
| 8 | `-[VCONLINE_GAMECENTER_MANAGER verifyPlayer:publicKeyUrl:signature:salt:timestamp:]` | `0x1001ad0c8` | 直接 no-op；原实现 `dataWithContentsOfURL → SecCertificateCreateWithData → SecTrustEvaluate → SecKeyCopyPublicKey → CC_SHA256 → SecKeyRawVerify`，void 返回、结果丢弃 |
| 9 | `+[DCAppAttestService isSupported]` | DeviceCheck | 固定 `YES` |
| 10 | `-[DCAppAttestService generateKeyWithCompletionHandler:]` | DeviceCheck | 回固定 keyId + `nil` |
| 11 | `-[DCAppAttestService attestKey:clientDataHash:completionHandler:]` | DeviceCheck | 回 1024B 假 attestation + `nil` |
| 12 | `-[DCAppAttestService generateAssertion:clientDataHash:completionHandler:]` | DeviceCheck | 回 256B 假 assertion + `nil` |
| 13 | `GKAchievement` / `GKScore` / `GKLeaderboard` 的 report / load | GameKit | 直接回成功 / 空数组，避免假身份下异步报错路径 |

假对象兜底：`isKindOfClass:` 对 `GKLocalPlayer` 返回 `YES`；`valueForUndefinedKey:` 返回 `nil`；`methodSignatureForSelector:` / `forwardInvocation:` 对未知 selector 返回零值，不抛 `unrecognized selector`。

---

## 3. 构建

> 本机（Windows）没有 Xcode / iOS SDK，二进制产物生成需在 macOS 上执行；下面两条路二选一。

### 3.1 方式 A：Theos

```bash
cd NBAGC
export THEOS=~/theos
make clean && make
make package          # 生成 packages/com.2ksports.nba2k27arcade.nbagc_*.deb
```

TrollStore / 越狱机安装 deb（`dpkg -i` 或 Filza 安装），tweak 通过 `NBAGC.plist` 自动注入 bundle `com.2ksports.nba2k27arcade`。

### 3.2 方式 B：clang 直编 + IPA 注入（不依赖 Theos）

```bash
cd NBAGC
chmod +x build_clang.sh inject_ipa.sh
./build_clang.sh
# 产出 out/NBAGC.dylib（arm64为主，arm64e失败自动跳过）

./inject_ipa.sh /path/to/NBA2K27.ipa /path/to/NBA2K27_NBAGC.ipa
```

`inject_ipa.sh` 步骤：
1. 解包 IPA，放 `Frameworks/NBAGC.dylib`
2. `insert_dylib --strip-codesig --inplace @executable_path/Frameworks/NBAGC.dylib "NBA 2K27 Arcade Edition"`（无 `insert_dylib` 则 `optool install -c load -p ... -t ...`）
3. `codesign -d --entitlements :-` 提取原 entitlement（含 `com.apple.developer.game-center`、`appattest-environment=production`、`application-identifier=6R98F8V5N5.com.2ksports.nba2k27arcade`）
4. 重签 `Frameworks/*.dylib` 与 app 包
5. zip 回 IPA

安装：越狱机 / TrollStore（`ideviceinstaller -i NBA2K27_NBAGC.ipa` 或 Filza 点击安装）。
原包已有 `Frameworks/NBA2K27.dylib`（UltimateFix）也伪造 `GKLocalPlayer`，两者同时存在不冲突（后安装的 hook 生效）；若要排除干扰可在重签前删掉它并去掉主二进制里对应 `LC_LOAD_DYLIB`。

---

## 4. 验证（控制台日志 / `idevicesyslog`）

启动后应看到：

```text
[NBAGC] hooked +[GKLocalPlayer localPlayer]
[NBAGC] hooked +[GKLocalPlayer local]
[NBAGC] hooked -[GAMECENTER_MANAGER doneGameCenterAuthentication:]
[NBAGC] hooked -[VCONLINE_GAMECENTER_MANAGER doneGameCenterAuthentication:]
[NBAGC] hooked -[VCONLINE_GAMECENTER_MANAGER verifyPlayer:publicKeyUrl:signature:salt:timestamp:]
[NBAGC] hooked -[DCAppAttestService generateKeyWithCompletionHandler:]
...
[NBAGC] installed. bundle=com.2ksports.nba2k27arcade
[NBAGC] fake setAuthenticateHandler -> handler(nil, nil) [authenticated=YES]
[NBAGC] -[GAMECENTER_MANAGER doneGameCenterAuthentication:(null)] -> forced nil
Player login success! ID: Player
AUTHENTICATED
[NBAGC] fake fetchItemsForIdentityVerificationSignature -> success (ts=...)
[NBAGC] -[VCONLINE_GAMECENTER_MANAGER verifyPlayer:...] skipped ...
```

判定标准：
- 不再出现 `GAMECENTER: Fetch authentication info failed` / `Game Center Unavaliable! Reason:`
- 出现 `Player login success! ID:` 与 `AUTHENTICATED`
- 出现 `GENERATE_SIGNATURE_SUCCESS`
- 不再走 `GENERATE_SIGNATURE_FAIL`

排查：
- 找不到类 → 看 `NBAGC` 日志里 `not found on ...`，确认安装到了 `com.2ksports.nba2k27arcade` 而不是其他 App
- 游戏崩在假对象上 → 看 `unrecognized selector` 栈，把该 selector 加进 `NBAGCFakeLocalPlayer` 显式实现
- `insert_dylib` 后无法启动 → 确认主二进制 `cryptid=0`（不要再对它做 `cryptid` 处理），并用 `codesign -dv` 检查签名

---

## 4. 没有 Mac 怎么出成品 IPA（Windows 路线）

`NBAGC.m` 必须用 iOS SDK（arm64-apple-ios17.0）编译，Windows 编不了 dylib；有两条路绕开"必须买 Mac"：

### 4.1 路 A：GitHub Actions 云编译（推荐，本机零工具）

1. GitHub 新建仓库（public），把整个 `NBAGC` 目录当仓库根推上去（`.github/workflows/build_nbagc.yml` 会被识别）。
2. push 到 `main` 自动触发，或仓库 → Actions → `build-nbagc` → Run workflow。
3. 流程（`ubuntu-24.04` runner，避免 macOS runner 的分钟数/账单问题）：
   - `apt install clang lld`
   - `git clone --filter=blob:none --sparse https://github.com/theos/sdks.git` 只取 `iPhoneOS16.5.sdk`
   - `clang -target arm64-apple-ios15.0 -isysroot <SDK> -fobjc-arc -dynamiclib -fuse-ld=lld -Wl,-undefined,dynamic_lookup -Wl,-adhoc_codesign -framework Foundation -framework UIKit -framework GameKit -o out/NBAGC.dylib NBAGC.m`
   - 上传 artifact `NBAGC-dylib`（内含 `NBAGC.dylib`，arm64，ad-hoc 签名）
4. 下载 artifact → 解压出 `NBAGC.dylib` 放到 `NBAGC\out\NBAGC.dylib` → 走 4.2 本地注入打包。

### 4.2 路 B：本地 Windows 注入（无需 Mac），dylib 从路 A 或 WSL 拿

Windows 上注入和重打 IPA 纯 Python 就能做（已实测）：

```powershell
# 1) 拿 NBAGC.dylib：路 A 的 artifact，或 WSL+Theos 编出来，放到 NBAGC\out\NBAGC.dylib
# 2) 注入 + 重打 IPA（输出未重签，供 TrollStore 直接装）
python NBAGC\repack_no_mac.py "F:\ios.zip\ios\ios\NBA 2K27_ipa_contents" "E:\NBA2K27_NBAGC.ipa"
# 也接受 .ipa 文件作为输入：python repack_no_mac.py input.ipa out.ipa
```

脚本做的事：复制 `Payload` 到临时目录（不动源目录）→ 放 `Frameworks/NBAGC.dylib` → `add_loadcmd.py` 给主二进制追加 `LC_LOAD_DYLIB @executable_path/Frameworks/NBAGC.dylib`（原 `ncmds 49 → 50`，只改 0x1578 起 72 字节零填充区）→ zip 成 IPA（约 1.6~1.7 GB）。

不重签时的安装 / 签名：

| 设备状态 | 怎么装 |
|---|---|
| TrollStore（ios 14.0–16.6.1 / 17.0 部分版本） | 直接点装，TrollStore 安装时自带伪签名处理 |
| 越狱 + AppSync Unified | 直接 `Filza` 安装即可（AppSync 放行伪签） |
| 未越狱、无 TrollStore | 用 Windows 版 **Sideloadly / AltStore** 以个人 Apple ID 重签安装；免费账号 7 天过期 |

未越狱个人重签会丢掉 `com.apple.developer.game-center` / `appattest` entitlement，但 NBAGC 已经在客户端把 Game Center 判定全部短路，理论仍可用（未真机验证）。

### 4.3 路 C：WSL2 + Theos 编 dylib（本机 Windows 完全离线）

```bash
# WSL2 Ubuntu
sudo apt update && sudo apt install -y clang make git perl python3 zip unzip curl ldid
git clone --recursive https://github.com/theos/theos.git ~/theos
mkdir -p ~/theos/sdks && cd ~/theos/sdks
# 从 https://github.com/theos/sdks/releases 下载 iPhoneOS17.x.sdk.tar.gz 后：
tar xzf iPhoneOS17.x.sdk.tar.gz
cd /mnt/e/workbuddycreat/2026-12-18-17-51-28/NBAGC
THEOS=~/theos make            # 产出 .theos/obj/NBAGC.dylib（arm64）
```

（WSL 路线未在本机实测，按 Theos Linux 官方安装步骤执行；编出 dylib 后复制到 `NBAGC/out/NBAGC.dylib` 再走 4.2。）

---

## 5. 边界（照实说）

- 本 dylib 处理的是**客户端**验证：`isAuthenticated`、身份五元组、本地 `SecTrust/SecKeyRawVerify` 验签、App Attest 本地调用、排行榜/成就上报回调。
- 服务端（2K / Apple）若对身份签名做真实公钥验签，假签名过不了服务端；联机匹配、云端存档等依赖真实 Game Center 会话的功能不在本工具范围内。
- Game Center 登录弹窗被短路，不会再弹系统登录界面。

---

## 6. 回滚

- Theos：卸载 deb
- IPA：用注入前的原始 IPA 重装
- 所有操作只影响副本 IPA，原始 IPA 不动

---

## 7. v3 追加：ARCADEONLINE 会话状态强制 + 网络追踪

背景：GC 绕过生效后，主菜单不再弹 Game Center，但服务器对假身份返回 403，脚本层弹「无法连接服务器」，「离线游玩」按钮无响应。

v3 做的事（`NBAGC.m` 里 `NBAGCForceArcadeOnlineSession`）：

| 事件函数（脚本层可调） | 主二进制地址 (vm) | 补丁 |
|---|---|---|
| `ARCADEONLINESERVICE_COMPONENT_Event_IsSessionValidWithId` | `0x10256E3B4` | `mov w0,#1; ret` |
| `..._HasVerifiedSessionWithId` | `0x10256E7D4` | `mov w0,#1; ret` |
| `..._IsAppAttestPassedWithId` | `0x10256E4BC` | `mov w0,#1; ret` |
| `..._IsGameCenterAuthenticatedWithId` | `0x10256E16C` | `mov w0,#1; ret` |
| `..._IsGameCenterAllowedAgeWithId` | `0x10256E2AC` | `mov w0,#1; ret` |
| `..._GetIsSessionDisabledWithId` | `0x10256E8DC` | `mov w0,#0; ret` |

- 地址来自 `__DATA_CONST` 里 `{code_ptr, name_str}` 事件表（文件偏移 `0xbc50bc0`–`0xbc50c30`），已核对函数名。
- 运行时用 `vm_protect(VM_PROT_COPY|WRITE)` 改 `__TEXT` 页，改完 `sys_icache_invalidate` 并恢复 `R|X`。
- 另 swizzle `-[NSURLSession dataTaskWithRequest:completionHandler:]`，把请求/响应写到 `Documents/nbagc_trace.log`（同时 NSLog）。
- `repack_no_mac.py` 会在临时副本的 `Info.plist` 补 `UIFileSharingEnabled` / `LSSupportsOpeningDocumentsInPlace`，方便在系统「文件」App 里直接拿日志。

---

## 8. v4：撤掉运行时改代码页，改成打包期静态补丁

v3 在真机（iPhone OS 27.2.1）上安装后启动即闪退。崩溃日志：

```text
termination.namespace = CODESIGNING
termination.indicator = Invalid Page
ktriageinfo = VM - (arg = 0x0) Failed to fault in a page with execute permissions
NBAGCPatchBoolRet, symbolLocation 208
```

根因：运行期 `vm_protect(VM_PROT_WRITE|VM_PROT_COPY)` 改主二进制 `__TEXT` 代码页，
iOS 的代码签名页校验（AMFI）当场判定页哈希失效，直接 SIGKILL。

v4 改法：

- `NBAGC.m` 删掉 `NBAGCPatchBoolRet` / `NBAGCForceArcadeOnlineSession` 及 `mach`/`sys_icache_invalidate` 相关代码；
  运行时不再写任何代码页。保留：Game Center 全量绕过（v2 已真机验证不崩）+ `NSURLSession` 追踪日志。
- 新增 `patch_static.py`：打包阶段直接改主二进制里 6 个 getter 的前两条指令
  （`mov w0,#0/1 ; ret`）。改完的内容由安装器重签时重新计算签名，运行时不再触碰 `__TEXT`。
- `repack_no_mac.py` 在 `add_loadcmd` 之后自动调用 `patch_static.apply()`；加 `--no-static-patch` 可跳过。

```bash
python NBAGC/repack_no_mac.py "F:\ios.zip\ios\ios\NBA 2K27_ipa_contents" "E:\NBA2K27_NBAGC_v4.ipa"
# 输出应包含：
# [+] IsSessionValidWithId  @0x256e3b4  9bd57f6 a9014ff4 -> 52800020 d65f03c0 ...
# [=] patch_static done: patched=6 already=0 failed=0
```

日志仍然是 `Documents/nbagc_trace.log`（`UIFileSharingEnabled` 已开，可在「文件」App → NBA 2K27 里直接取出）。

---

## 9. v5：全量打点 + GAMECENTERUTILITY 两个 getter

v4 真机安装后不再闪退，`nbagc_trace.log` 里能看到：

```text
12:57:36 slide=0x84000 ...            <- v3 遗留（每次启动写一行后即被 codesign 杀）
13:56:04 installed. bundle=com.2ksports.nba2k26arcadeedition (v4: no runtime __TEXT patch)
13:56:06 REQ GET https://www.icloud.com   ->  13:56:08 RSP status=200
```

（`bundle=...2k26...` 是原包里的 iPAStore UltimateFix dylib 把 `bundleIdentifier` 假成了 2K26；IPA 里 Info.plist 实际是 `com.2ksports.nba2k27arcade`。）

v4 的 6 个 ARCADEONLINE getter 让会话校验过了，游戏往前一步后弹出「请登录 Game Center 以继续」，
而且没有任何 2K 服务器请求。v5 做的事：

1. `NBAGC.m` 里所有 hook 的日志改走 `NBAGCLog`（同时写 `nbagc_trace.log`），包括每条 hook 安装成功/失败、
   `setAuthenticateHandler` / `doneGameCenterAuthentication:` / `verifyPlayer` / App Attest / 排行榜上报；
2. 新增 `NBAGCTraceExtraGameKit()`：只打点不改行为，记录 `GKMatchmaker sharedMatchmaker` /
   `findMatchForRequest:withCompletionHandler:` / `findPlayersForHostedRequest:withCompletionHandler:` /
   `-[GKMatchmakerViewController initWithMatchRequest:]` / `-[GKGameCenterViewController initWithLeaderboard:playerScope:timeScope:]` /
   `-[GKPlayer loadPhotoForSize:withCompletionHandler:]`，用来抓到底哪个 GameKit 调用把系统登录弹窗引出来；
3. `patch_static.py` 的 TARGETS 增加 `__DATA_CONST` 事件表（`0xbc523f0` / `0xbc52480`）里的两个 getter：

| 事件函数 | vm | 补丁 |
|---|---|---|
| `GAMECENTERUTILITY_COMPONENT_Event_IsAuthenticatedWithId` | `0x102582ED4` | `mov w0,#1; ret` |
| `GAMECENTERUTILITY_COMPONENT_Event_IsPlayerPhotoDisabledWithId` | `0x102583604` | `mov w0,#1; ret` |

干跑校验：`patched=8 already=0 failed=0`。

---

## 10. v6：定位到真正弹登录框的四个 ObjC 方法并静态 ret

v5 真机反馈：主页「辉煌生涯」「联盟模式」、快速比赛里的「多人游戏」「了解…」会弹系统 Game Center 登录框，
其余部分模式可玩。v5 trace 里 `gktrace` 一行都没有，说明 v5 打点的
`GKGameCenterViewController initWithLeaderboard:playerScope:timeScope:` 根本不存在于当前系统。

v6 改用 ObjC 类方法表定位：直接解码 `__objc_classlist` 里
`GAMECENTER_MANAGER` / `VCONLINE_GAMECENTER_MANAGER` 的相对方法列表（selref 间接名），
找到 `showDashboardView`、`showLeaderboardView:`、`showMatchmakerView:` 的 IMP，再反汇编确认：

```text
-[GAMECENTER_MANAGER showDashboardView]            0x1029343A8
  [GKLocalPlayer.localPlayer isAuthenticated] == YES
  -> [self currentGameCenterViewController] == nil
  -> vc = [[GKGameCenterViewController alloc] initWithState:-1]   （旧系统走 init + setViewState:）
  -> [self setCurrentGameCenterViewController:vc]
  -> [vc setGameCenterDelegate:self]
  -> [[self parentViewController] presentViewController:vc animated:YES completion:nil]

-[VCONLINE_GAMECENTER_MANAGER showDashboardView]   0x1001AC15C
  [GKLocalPlayer.local isAuthenticated] == YES
  -> [[GKGameCenterViewController alloc] init] + setViewState:4 + setModalInPresentation:YES
  -> setGameCenterDelegate:self -> [parentViewController presentViewController:...]

-[GAMECENTER_MANAGER showLeaderboardView:]         0x102934844
  -> [[GKGameCenterViewController alloc] initWithLeaderboardID:playerScope:timeScope:]
  -> setLeaderboardIdentifier: -> present

-[GAMECENTER_MANAGER showMatchmakerView:]          0x1029363B4
  -> dismiss 旧 currentMatchmakerViewController -> set 新 VC -> present
```

这几个方法都是在 `isAuthenticated == YES` 之后才继续——正是我们的假 `GKLocalPlayer`
让它们走到了 `presentViewController`；设备并没有真正登录 Game Center，
`GKGameCenterViewController` 一被 present，系统就显示「Sign in to Game Center」。
这就是那四个入口弹窗的直接来源，不是网络层、不是 entitlement、也不是资源包。

v6 修复（两层）：

1. `patch_static.py` 增加 4 个 void 方法 → 开头单条 `ret`：

| 方法 | vm | 补丁 |
|---|---|---|
| `-[GAMECENTER_MANAGER showDashboardView]` | `0x1029343A8` | `ret` |
| `-[VCONLINE_GAMECENTER_MANAGER showDashboardView]` | `0x1001AC15C` | `ret` |
| `-[GAMECENTER_MANAGER showLeaderboardView:]` | `0x102934844` | `ret` |
| `-[GAMECENTER_MANAGER showMatchmakerView:]` | `0x1029363B4` | `ret` |

   仍是打包期静态改写，运行时绝不碰 `__TEXT`，不会触发 `CODESIGNING Invalid Page`。

2. `NBAGC.m` 运行时兜底（只做 ObjC swizzle，不改代码页）：
   - swizzle `-[UIViewController presentViewController:animated:completion:]`：
     任何 bundle 属于 `GameKit.framework` / `GameCenterUI` / `GameCenterFoundation`
     或类名是 `GKGameCenterViewController` / `GKMatchmakerViewController` 等的 VC，直接丢弃并写 trace `[BLOCKED GameKit VC]`；
   - swizzle `+[UIAlertController alertControllerWithTitle:message:preferredStyle:]`：
     记录所有原生弹窗的 title/message，便于确认剩下的提示到底是谁弹的；
   - swizzle 真实 `GKLocalPlayer` 实例的 `isAuthenticated` / `setAuthenticateHandler:` /
     `fetchItemsForIdentityVerificationSignature:`，兜住不经由假对象的调用路径。

干跑校验：`patched=12 already=0 failed=0`。

## 11. v7：纯诊断轮（不修业务逻辑，只定位 C++ 主用户流程卡点）

v6 真机 trace 已证实：
- `presentViewController` 只出现过 `VCBoot_MainViewController -> VCBoot_MoviePlayerViewController` 一次；
- 没有任何 `uialert`、没有 `[BLOCKED GameKit VC]`；
- 说明「请登录 Game Center 以继续。」不是 UIKit/GameKit 系统框，而是 2K 引擎自绘面板
  （静态定位到 `VCUSERS::ShowSignInDialog` / `NBAMAINMENU_SWITCHUSER`）。

第二轮静态分析（`NBA2K27_GC弹窗根因定位_第二轮.md`）确认 GC 认证链在 v6 已走通，
剩余卡点在 C++ 侧 `eventCallback` / 事件数据是否送到。v7 只加 swizzle 探针（不新增
`__TEXT` 补丁、不改任何返回值），把下面 5 件事写进 `Documents/nbagc_trace.log`：

| 探针 | 观察点 |
|---|---|
| `NSNotificationCenter postNotificationName:object:[userInfo:]` | 引擎发出的通知名（`SetupEventCallbackEvent` / `AuthenticatePlayerEvent` / `GenerateIdentity` …）与 userInfo 内容 |
| `NSNotificationCenter addObserver:selector:name:object:` | 谁在监听哪个通知、selector 是什么（`VCONLINE_GAMECENTER_MANAGER registerEventHandler` 注册 8 个） |
| `GAMECENTER_MANAGER setEventCallback:` / `handleSetupEventCallback:` | `eventCallback` 是否被装上（`userInfo[@"eventCallback"]` → NSData → 8 字节函数指针） |
| `GAMECENTER_MANAGER invokeEventCallback:withData:` | 发 `AUTHENTICATED` 时 `eventCallback` 是 SET 还是 nil，data 是什么 |
| `GAMECENTER_MANAGER / VCONLINE_GAMECENTER_MANAGER getUser:fromPlayer:` | 假 `GKLocalPlayer` 写入 C++ 用户结构的 id/alias 字符串 |

辅助结论（静态）：
- `VCONLINE_GAMECENTER_MANAGER -handleSetupEventCallback:` 方法体只有一条 `ret`（0x1001AD6D0），是空实现；
- `GAMECENTER_MANAGER -handleSetupEventCallback:`（0x1029359A0）才是真正从
  `notification.userInfo[@"eventCallback"]` 取 NSData → 解引用得到回调指针 → `setEventCallback:` 的实现；
- `GAMECENTER_MANAGER invokeEventCallback:withData:`（0x10293635C）在 `eventCallback == nil` 时直接返回；
- `VCONLINE_GAMECENTER_MANAGER -handleAuthenticatePlayer:` 在 `[GKLocalPlayer local] isAuthenticated`
  为真时 post `GenerateIdentity`；`GAMECENTER_MANAGER -handleAuthenticatePlayer:` 调用 `setAuthenticateHandler:`。

未新增静态补丁（`patch_static.py` 仍为 v6 的 12 处）。


## 12. v8：修正 v7 探针的裸指针形参（真实设备 .ips 定论）

v7 真机闪退已用 3 份 `.ips` 定位（`NBA2K27_v7闪退分析.md`）：
- 主线程 `EXC_BAD_ACCESS / SIGSEGV @0x7f8a9bb7018`，顶帧 `objc_retain` ← `nb_trace_gc_setEventCallback+44`
  ← `-[GAMECENTER_MANAGER init]+0x68` ← 单例访问函数 `0x10293836c`；
- `-[GAMECENTER_MANAGER setEventCallback:]`（0x102938224）原实现只有 `str x2,[x0,#0x58]; ret`，
  参数是**裸 64 位 C 函数指针**（init 传 `0x10293af04`），不是 ObjC 对象；
- `invokeEventCallback:withData:`（0x10293635c）`br x2` 直接调用它：`name` 是 C 字符串
  （`"AUTHENTICATED"` @0x1045e9e37），`data` 是栈上 C 结构；
- v7 把形参写成 `id`，ARC 在函数入口自动 `objc_retain(cb)` → 把代码地址当对象读 isa → 崩。

v8 改动（只改探针签名/落盘过滤，不改业务行为、不新增 `__TEXT` 补丁）：
- `nb_trace_gc_setEventCallback` 形参 `id cb` → `void *cb`；
- `nb_trace_gc_invoke` 形参 `id name, id data` → `const char *name, void *data`，日志改 `%s` + `%p`；
- 新增 `NBAGCGetEventCallbackRaw()`：用 `class_getMethodImplementation` 调 `eventCallback` getter，
  返回 `void *`（不再用 `valueForKey:`，不进 ARC 的 `id` 通道）；
- `handleSetupEventCallback:` 探针打印 `cbBefore=%p / cbAfter=%p`（初始默认回调 `0x10293af04`）；
- `NSNotificationCenter` swizzle 保留，但 `post/addObserver/addObserverBlock` 只落盘名字含
  `Event` / `GameCenter` 的通知（v7 每轮 500+ 行系统通知噪声）；
- 其余探针（`handleSetupEventCallback:` / `handleAuthenticatePlayer:` 的 `note` 是 NSNotification 对象；
  `getUser:fromPlayer:` 的 `buf` 已是 `void *`、`player` 是真对象）已复核安全。
