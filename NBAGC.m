//
//  NBAGC.m —— NBA 2K27 Arcade Edition Game Center 全量绕过 dylib
//  目标：com.2ksports.nba2k27arcade (arm64，iOS 17.0+)
//  二进制：Payload/NBA 2K27 Arcade Edition.app/NBA 2K27 Arcade Edition (arm64, cryptid=0)
//
//  作用面（全部在客户端，基于主二进制反汇编结论）：
//    1. +[GKLocalPlayer localPlayer] / +[GKLocalPlayer local]        -> 假玩家对象（已认证）
//    2. -[GAMECENTER_MANAGER doneGameCenterAuthentication:]          -> 强制 error=nil 成功分支
//    3. -[VCONLINE_GAMECENTER_MANAGER doneGameCenterAuthentication:] -> 同上
//    4. -[VCONLINE_GAMECENTER_MANAGER verifyPlayer:publicKeyUrl:signature:salt:timestamp:]
//                                                                    -> no-op（原实现做 SecTrust/SecKeyRawVerify，void 返回）
//    5. -[GAMECENTER_MANAGER generateAuthenticateSignature] / VCONLINE handleGenerateIdentity:
//       -> 内部走 [GKLocalPlayer local] + fetchItemsForIdentityVerificationSignature:，
//          由假对象直接回 256B 假签名 / 8B 假 salt / 当前时间戳 / error=nil
//    6. App Attest（DCAppAttestService）：generateKey / attestKey / generateAssertion 全部回假数据 + error=nil
//    7. 排行榜/成就上报：直接回完成回调，避免假身份下服务端拒绝导致卡流程
//
//  编译：见 Makefile（Theos）或 build_clang.sh（Xcode SDK 直编）
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <GameKit/GameKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

static const char *kNBAGCTag = "[NBAGC]";

static void NBAGCLog(NSString *fmt, ...);

static Class NBAGCFindClass(const char *name, const char *frameworkPath) {
    Class c = objc_getClass(name);
    if (c) return c;
    if (frameworkPath) {
        void *h = dlopen(frameworkPath, RTLD_NOW);
        (void)h;
    }
    return objc_getClass(name);
}

#pragma mark - 假 GKLocalPlayer

@interface NBAGCFakeLocalPlayer : NSObject
@property (nonatomic, copy) void (^storedAuthenticateHandler)(UIViewController *, NSError *);
@property (nonatomic, assign) NSUInteger handlerCallCount;
+ (instancetype)shared;
@end

@implementation NBAGCFakeLocalPlayer

+ (instancetype)shared {
    static NBAGCFakeLocalPlayer *inst;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[NBAGCFakeLocalPlayer alloc] init];
    });
    return inst;
}

#pragma mark 类型伪装（游戏里若有 isKindOfClass:[GKLocalPlayer class] 判定）

- (BOOL)isKindOfClass:(Class)aClass {
    if (aClass == [NBAGCFakeLocalPlayer class] || aClass == [NSObject class]) return YES;
    Class gk = NSClassFromString(@"GKLocalPlayer");
    if (gk && aClass == gk) return YES;
    return [super isKindOfClass:aClass];
}

- (BOOL)isMemberOfClass:(Class)aClass {
    Class gk = NSClassFromString(@"GKLocalPlayer");
    if (gk && aClass == gk) return YES;
    return [super isMemberOfClass:aClass];
}

#pragma mark 认证状态

- (BOOL)isAuthenticated { return YES; }
- (BOOL)authenticated { return YES; }
- (BOOL)isUnderage { return NO; }
- (BOOL)scopedIDsArePersistent { return YES; }
- (BOOL)multiplayerGamingRestricted { return NO; }
- (BOOL)isMultiplayerGamingRestricted { return NO; }
- (BOOL)isDefaultLeaderboardIdentifierSet { return YES; }
- (BOOL)areAllFriendsLoaded { return YES; }

#pragma mark 身份信息

- (NSString *)alias { return @"Player"; }
- (NSString *)displayName { return @"Player"; }
- (NSString *)playerID { return @"T:00000000000000000000000000000001"; }
- (NSString *)teamPlayerID { return @"T:00000000000000000000000000000001"; }
- (NSString *)gamePlayerID { return @"G:00000000000000000000000000000001"; }
- (NSString *)scopedPlayerID { return @"G:00000000000000000000000000000001"; }
- (NSString *)teamIdentifier { return @"00000000000000000000000000000001"; }

#pragma mark authenticateHandler（游戏通过它拿“已认证”回调）

- (void (^)(UIViewController *, NSError *))authenticateHandler {
    return self.storedAuthenticateHandler;
}

- (void)setAuthenticateHandler:(void (^)(UIViewController *, NSError *))handler {
    self.storedAuthenticateHandler = handler;
    if (!handler) return;
    // 防止游戏在回调里再次 set 导致无限重入
    if (self.handlerCallCount > 32) {
        NBAGCLog(@"%s fake setAuthenticateHandler: reentry cap hit, skip", kNBAGCTag);
        return;
    }
    self.handlerCallCount += 1;
    dispatch_async(dispatch_get_main_queue(), ^{
        NBAGCLog(@"%s fake setAuthenticateHandler -> handler(nil, nil) [authenticated=YES]", kNBAGCTag);
        handler(nil, nil);
    });
}

- (void)clearAuthenticateHandler {
    self.storedAuthenticateHandler = nil;
}

#pragma mark 身份签名（iOS 17 fetchItemsForIdentityVerificationSignature:）

- (void)fetchItemsForIdentityVerificationSignature:
    (void (^)(NSURL *publicKeyURL, NSData *signature, NSData *salt, uint64_t timestamp, NSError *error))completion {
    if (!completion) return;
    NSURL *url = [NSURL URLWithString:@"https://static.gc.apple.com/public-key/2"];
    NSData *signature = [NSMutableData dataWithLength:256];
    NSData *salt = [NSMutableData dataWithLength:8];
    uint64_t timestamp = (uint64_t)[[NSDate date] timeIntervalSince1970];
    dispatch_async(dispatch_get_main_queue(), ^{
        NBAGCLog(@"%s fake fetchItemsForIdentityVerificationSignature -> success (ts=%llu)",
              kNBAGCTag, (unsigned long long)timestamp);
        completion(url, signature, salt, timestamp, nil);
    });
}

- (void)generateIdentityVerificationSignatureWithCompletionHandler:
    (void (^)(NSURL *publicKeyURL, NSData *signature, NSData *salt, uint64_t timestamp, NSError *error))completion {
    [self fetchItemsForIdentityVerificationSignature:completion];
}

#pragma mark 监听器 / 好友列表（空实现 + 成功回调，避免异步报错路径）

- (void)registerListener:(id)listener {}
- (void)unregisterListener:(id)listener {}
- (void)unregisterAllListeners {}
- (void)registerGameListener:(id)listener {}
- (void)unregisterGameListener:(id)listener {}

- (void)loadChallengableFriendsWithCompletionHandler:(void (^)(NSArray *, NSError *))completion {
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(@[], nil); });
}
- (void)loadRecentPlayersWithCompletionHandler:(void (^)(NSArray *, NSError *))completion {
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(@[], nil); });
}
- (void)loadFriendsWithCompletionHandler:(void (^)(NSArray *, NSError *))completion {
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(@[], nil); });
}
- (void)loadFriendsAuthorizationStatus:(void (^)(NSInteger, NSError *))completion {
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(3, nil); });
}

#pragma mark KVC / 未知 selector 兜底（返回 0 / nil，不崩）

- (id)valueForUndefinedKey:(NSString *)key { return nil; }
- (void)setValue:(id)value forUndefinedKey:(NSString *)key {}

- (NSMethodSignature *)methodSignatureForSelector:(SEL)sel {
    NSMethodSignature *ms = [super methodSignatureForSelector:sel];
    if (ms) return ms;
    return [NSMethodSignature signatureWithObjCTypes:"v@:@"];
}

- (void)forwardInvocation:(NSInvocation *)invocation {
    NSUInteger len = invocation.methodSignature.methodReturnLength;
    if (len > 0) {
        void *zero = calloc(1, len);
        if (zero) {
            [invocation setReturnValue:zero];
            free(zero);
        }
    }
}

@end

#pragma mark - 原 IMP 存根与 hook 实现

static GKLocalPlayer *(*gOrig_localPlayer)(id, SEL);
static GKLocalPlayer *(*gOrig_local)(id, SEL);
static IMP gOrig_gcDoneAuth;
static IMP gOrig_vcDoneAuth;
static IMP gOrig_vcVerifyPlayer;

static GKLocalPlayer *nb_hook_localPlayer(id self, SEL _cmd) {
    return (GKLocalPlayer *)[NBAGCFakeLocalPlayer shared];
}

static GKLocalPlayer *nb_hook_local(id self, SEL _cmd) {
    return (GKLocalPlayer *)[NBAGCFakeLocalPlayer shared];
}

// -[GAMECENTER_MANAGER doneGameCenterAuthentication:] —— 无论 error 是什么，一律按 nil 走成功分支
static void nb_hook_gcDoneAuth(id self, SEL _cmd, id error) {
    NBAGCLog(@"%s -[GAMECENTER_MANAGER doneGameCenterAuthentication:%@] -> forced nil", kNBAGCTag, error);
    if (gOrig_gcDoneAuth) {
        ((void (*)(id, SEL, id))gOrig_gcDoneAuth)(self, _cmd, nil);
    }
}

// -[VCONLINE_GAMECENTER_MANAGER doneGameCenterAuthentication:] —— 同上
static void nb_hook_vcDoneAuth(id self, SEL _cmd, id error) {
    NBAGCLog(@"%s -[VCONLINE_GAMECENTER_MANAGER doneGameCenterAuthentication:%@] -> forced nil", kNBAGCTag, error);
    if (gOrig_vcDoneAuth) {
        ((void (*)(id, SEL, id))gOrig_vcDoneAuth)(self, _cmd, nil);
    }
}

// -[VCONLINE_GAMECENTER_MANAGER verifyPlayer:publicKeyUrl:signature:salt:timestamp:]
// 原实现：dataWithContentsOfURL(publicKeyUrl) -> SecTrust -> SecKeyRawVerify，void 返回，结果丢弃。
// 直接 no-op，省掉证书下载和验签。
static void nb_hook_vcVerifyPlayer(id self, SEL _cmd, id player, id publicKeyUrl, id signature, id salt, uint64_t timestamp) {
    NBAGCLog(@"%s -[VCONLINE_GAMECENTER_MANAGER verifyPlayer:...] skipped (player=%@ url=%@ saltLen=%lu sigLen=%lu ts=%llu)",
          kNBAGCTag, player, publicKeyUrl,
          (unsigned long)[(NSData *)salt length],
          (unsigned long)[(NSData *)signature length],
          (unsigned long long)timestamp);
}

#pragma mark - App Attest 假证明（DCAppAttestService）

static NSString *const kNBAGCFakeKeyID = @"nbagc-fake-key-id-0001";
static NSData *NBAGCFakeBlob(NSUInteger length) {
    NSMutableData *d = [NSMutableData dataWithLength:length];
    if (length >= 4) {
        uint32_t magic = 0x4E424147; // "NBAG"
        memcpy(d.mutableBytes, &magic, sizeof(magic));
    }
    return d;
}

static void nb_hook_dc_generateKey(id self, SEL _cmd, void (^completion)(NSString *, NSError *)) {
    NBAGCLog(@"%s -[DCAppAttestService generateKeyWithCompletionHandler:] -> fake keyId", kNBAGCTag);
    if (!completion) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        completion(kNBAGCFakeKeyID, nil);
    });
}

static void nb_hook_dc_attestKey(id self, SEL _cmd, id keyId, id clientDataHash, void (^completion)(NSData *, NSError *)) {
    NBAGCLog(@"%s -[DCAppAttestService attestKey:%@ clientDataHash:(%lu) completionHandler:] -> fake attestation",
          kNBAGCTag, keyId, (unsigned long)[(NSData *)clientDataHash length]);
    if (!completion) return;
    NSData *attestation = NBAGCFakeBlob(1024);
    dispatch_async(dispatch_get_main_queue(), ^{
        completion(attestation, nil);
    });
}

static void nb_hook_dc_generateAssertion(id self, SEL _cmd, id keyId, id clientDataHash, void (^completion)(NSData *, NSError *)) {
    NBAGCLog(@"%s -[DCAppAttestService generateAssertion:%@ clientDataHash:(%lu) completionHandler:] -> fake assertion",
          kNBAGCTag, keyId, (unsigned long)[(NSData *)clientDataHash length]);
    if (!completion) return;
    NSData *assertion = NBAGCFakeBlob(256);
    dispatch_async(dispatch_get_main_queue(), ^{
        completion(assertion, nil);
    });
}

static BOOL nb_hook_dc_isSupported(id self, SEL _cmd) {
    NBAGCLog(@"%s +[DCAppAttestService isSupported] -> YES", kNBAGCTag);
    return YES;
}

#pragma mark - 排行榜 / 成就上报短路

static void nb_hook_reportAchievement(id self, SEL _cmd, void (^completion)(NSError *)) {
    NBAGCLog(@"%s -[GKAchievement reportAchievementWithCompletionHandler:] -> fake success", kNBAGCTag);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(nil); });
}

static void nb_hook_reportAchievements(id self, SEL _cmd, id achievements, void (^completion)(NSError *)) {
    NBAGCLog(@"%s +[GKAchievement reportAchievements:withCompletionHandler:] -> fake success (%lu)",
          kNBAGCTag, (unsigned long)[(NSArray *)achievements count]);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(nil); });
}

static void nb_hook_loadAchievements(id self, SEL _cmd, void (^completion)(NSArray *, NSError *)) {
    NBAGCLog(@"%s +[GKAchievement loadAchievementsWithCompletionHandler:] -> fake empty", kNBAGCTag);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(@[], nil); });
}

static void nb_hook_reportScore(id self, SEL _cmd, void (^completion)(NSError *)) {
    NBAGCLog(@"%s -[GKScore reportScoreWithCompletionHandler:] -> fake success", kNBAGCTag);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(nil); });
}

static void nb_hook_reportScores(id self, SEL _cmd, id scores, void (^completion)(NSError *)) {
    NBAGCLog(@"%s +[GKScore reportScores:withCompletionHandler:] -> fake success (%lu)",
          kNBAGCTag, (unsigned long)[(NSArray *)scores count]);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(nil); });
}

static void nb_hook_loadLeaderboards(id self, SEL _cmd, void (^completion)(NSArray *, NSError *)) {
    NBAGCLog(@"%s +[GKLeaderboard loadLeaderboardsWithCompletionHandler:] -> fake empty", kNBAGCTag);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(@[], nil); });
}

static void nb_hook_loadScores(id self, SEL _cmd, void (^completion)(NSArray *, NSError *)) {
    NBAGCLog(@"%s -[GKLeaderboard loadScoresWithCompletionHandler:] -> fake empty", kNBAGCTag);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(@[], nil); });
}

#pragma mark - v5：额外 GameKit 入口调用追踪（只记录，不改行为）

static void NBAGCSwizzleClassMethod(Class cls, const char *name, IMP newImp, IMP *outOld);
static void NBAGCSwizzleInstanceMethod(Class cls, const char *name, IMP newImp, IMP *outOld);

static IMP gOrig_mm_shared;
static IMP gOrig_mm_find;
static IMP gOrig_mm_findHosted;
static IMP gOrig_mmvc_initReq;
static IMP gOrig_gcvc_lb;
static IMP gOrig_gkplayer_photo;

static id nb_trace_mm_shared(id self, SEL _cmd) {
    NBAGCLog(@"gktrace +[GKMatchmaker sharedMatchmaker]");
    return gOrig_mm_shared ? ((id (*)(id, SEL))gOrig_mm_shared)(self, _cmd) : nil;
}

static void nb_trace_mm_find(id self, SEL _cmd, id req, id completion) {
    NBAGCLog(@"gktrace -[GKMatchmaker findMatchForRequest:withCompletionHandler:] req=%@", req);
    if (gOrig_mm_find) ((void (*)(id, SEL, id, id))gOrig_mm_find)(self, _cmd, req, completion);
}

static void nb_trace_mm_findHosted(id self, SEL _cmd, id req, id completion) {
    NBAGCLog(@"gktrace -[GKMatchmaker findPlayersForHostedRequest:withCompletionHandler:] req=%@", req);
    if (gOrig_mm_findHosted) ((void (*)(id, SEL, id, id))gOrig_mm_findHosted)(self, _cmd, req, completion);
}

static id nb_trace_mmvc_initReq(id self, SEL _cmd, id req) {
    NBAGCLog(@"gktrace -[GKMatchmakerViewController initWithMatchRequest:] req=%@", req);
    return gOrig_mmvc_initReq ? ((id (*)(id, SEL, id))gOrig_mmvc_initReq)(self, _cmd, req) : nil;
}

static id nb_trace_gcvc_lb(id self, SEL _cmd, id lb, long scope, long tscope) {
    NBAGCLog(@"gktrace -[GKGameCenterViewController initWithLeaderboard:playerScope:timeScope:] lb=%@ scope=%ld tscope=%ld", lb, scope, tscope);
    return gOrig_gcvc_lb ? ((id (*)(id, SEL, id, long, long))gOrig_gcvc_lb)(self, _cmd, lb, scope, tscope) : nil;
}

static void nb_trace_gkplayer_photo(id self, SEL _cmd, long size, id completion) {
    NBAGCLog(@"gktrace -[GKPlayer loadPhotoForSize:withCompletionHandler:] size=%ld player=%@", size, self);
    if (gOrig_gkplayer_photo) ((void (*)(id, SEL, long, id))gOrig_gkplayer_photo)(self, _cmd, size, completion);
}

static void NBAGCTraceExtraGameKit(void) {
    Class mm = objc_getClass("GKMatchmaker");
    if (mm) {
        NBAGCSwizzleClassMethod(mm, "sharedMatchmaker", (IMP)nb_trace_mm_shared, &gOrig_mm_shared);
        NBAGCSwizzleInstanceMethod(mm, "findMatchForRequest:withCompletionHandler:", (IMP)nb_trace_mm_find, &gOrig_mm_find);
        NBAGCSwizzleInstanceMethod(mm, "findPlayersForHostedRequest:withCompletionHandler:", (IMP)nb_trace_mm_findHosted, &gOrig_mm_findHosted);
    }
    Class mmvc = objc_getClass("GKMatchmakerViewController");
    if (mmvc) {
        NBAGCSwizzleInstanceMethod(mmvc, "initWithMatchRequest:", (IMP)nb_trace_mmvc_initReq, &gOrig_mmvc_initReq);
    }
    Class gcvc = objc_getClass("GKGameCenterViewController");
    if (gcvc) {
        NBAGCSwizzleInstanceMethod(gcvc, "initWithLeaderboard:playerScope:timeScope:", (IMP)nb_trace_gcvc_lb, &gOrig_gcvc_lb);
    }
    Class gkp = objc_getClass("GKPlayer");
    if (gkp) {
        NBAGCSwizzleInstanceMethod(gkp, "loadPhotoForSize:withCompletionHandler:", (IMP)nb_trace_gkplayer_photo, &gOrig_gkplayer_photo);
    }
}

#pragma mark - v6：拦截 GameKit 界面展示 + UIAlert 记录 + 真实 GKLocalPlayer 实例兜底

// 根因（静态反汇编已确认）：
//   -[GAMECENTER_MANAGER showDashboardView]              @ 0x1029343A8
//   -[VCONLINE_GAMECENTER_MANAGER showDashboardView]     @ 0x1001AC15C
//   -[GAMECENTER_MANAGER showLeaderboardView:]           @ 0x102934844
//   -[GAMECENTER_MANAGER showMatchmakerView:]            @ 0x1029363B4
// 这四个方法都会 alloc 一个 GKGameCenterViewController 并
// [parentViewController presentViewController:animated:completion:]。
// 其中 showDashboardView 只在 [GKLocalPlayer.localPlayer isAuthenticated] == YES 时继续 ——
// 正是我们的假 GKLocalPlayer 让它走到了 present，而设备实际上并没有登录 Game Center，
// 于是系统弹出「Sign in to Game Center」登录框。
// 主侧修复：patch_static.py 把上面四个 void 方法开头改成单条 `ret`。
// 这里再加一层运行时兜底：任何来自 GameKit / GameCenterUI 的 VC 都不允许被 present。

static IMP gOrig_presentVC;
static IMP gOrig_alertFactory_factory;

static BOOL NBAGCIsGameKitVC(UIViewController *vc) {
    if (!vc) return NO;
    NSString *cls = NSStringFromClass([vc class]);
    if ([cls isEqualToString:@"GKGameCenterViewController"] ||
        [cls isEqualToString:@"GKMatchmakerViewController"] ||
        [cls isEqualToString:@"GKTurnBasedMatchmakerViewController"] ||
        [cls isEqualToString:@"GKFriendRequestComposeViewController"] ||
        [cls isEqualToString:@"GKChallengeComposeViewController"] ||
        [cls isEqualToString:@"GKHostedAuthenticateViewController"]) {
        return YES;
    }
    NSBundle *b = [NSBundle bundleForClass:[vc class]];
    NSString *path = b.bundlePath ?: @"";
    if ([path rangeOfString:@"GameKit.framework"].location != NSNotFound ||
        [path rangeOfString:@"GameCenterUI"].location != NSNotFound ||
        [path rangeOfString:@"GameCenterFoundation"].location != NSNotFound) {
        return YES;
    }
    return NO;
}

static void nb_hook_presentVC(id self, SEL _cmd, UIViewController *vc, BOOL animated, void (^completion)(void)) {
    NSString *cls = NSStringFromClass([vc class]);
    BOOL block = NBAGCIsGameKitVC(vc);
    NBAGCLog(@"uipresent %@ -> %@ animated=%d%s",
             NSStringFromClass([self class]), cls ?: @"(nil)", animated,
             block ? " [BLOCKED GameKit VC]" : "");
    if (block) {
        if (completion) dispatch_async(dispatch_get_main_queue(), completion);
        return;
    }
    if (gOrig_presentVC) {
        ((void (*)(id, SEL, UIViewController *, BOOL, void (^)(void)))gOrig_presentVC)(
            self, _cmd, vc, animated, completion);
    }
}

// 记录所有原生 UIAlertController 的标题/正文：若弹窗其实来自游戏自己的 alert，
// trace 里会直接出现 title/message，下一轮就不用再猜。
static id nb_hook_alertFactory(id self, SEL _cmd, NSString *title, NSString *message, long style) {
    NBAGCLog(@"uialert title=%@ message=%@ style=%ld", title, message, style);
    if (gOrig_alertFactory_factory) {
        return ((id (*)(id, SEL, NSString *, NSString *, long))gOrig_alertFactory_factory)(
            self, _cmd, title, message, style);
    }
    return nil;
}

// 兜底：万一游戏拿到的是“真实” GKLocalPlayer 实例（不是我们的假对象），也按已认证处理。
static IMP gOrig_real_isAuthenticated;
static IMP gOrig_real_setAuthHandler;
static IMP gOrig_real_fetchItems;

static BOOL nb_real_isAuthenticated(id self, SEL _cmd) {
    return YES;
}

static void nb_real_setAuthenticateHandler(id self, SEL _cmd, id handler) {
    NBAGCLog(@"real GKLocalPlayer -setAuthenticateHandler: intercepted -> handler(nil,nil)");
    if (!handler) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        ((void (^)(id, id))handler)(nil, nil);
    });
}

static void nb_real_fetchItems(id self, SEL _cmd, id completion) {
    NBAGCLog(@"real GKLocalPlayer -fetchItemsForIdentityVerificationSignature: intercepted -> fake success");
    if (!completion) return;
    NSURL *url = [NSURL URLWithString:@"https://static.gc.apple.com/public-key/2"];
    NSData *sig = [NSMutableData dataWithLength:256];
    NSData *salt = [NSMutableData dataWithLength:8];
    uint64_t ts = (uint64_t)[[NSDate date] timeIntervalSince1970];
    dispatch_async(dispatch_get_main_queue(), ^{
        ((void (^)(id, id, id, uint64_t, id))completion)(url, sig, salt, ts, nil);
    });
}

#pragma mark - v4：网络追踪（Documents/nbagc_trace.log）

// v3 曾在运行时改主二进制 __TEXT 代码页（vm_protect + memcpy），
// iOS 27.2.1 的 codesign 页校验会立刻以 “CODESIGNING Invalid Page” SIGKILL。
// v4 撤掉全部代码页补丁：ARCADEONLINE 的 6 个会话状态 getter 改为
// repack_no_mac.py 在打包阶段调用 patch_static.py 静态改写 + 安装器重签。
// 运行时不再碰任何 __TEXT 页，这里只保留 NSURLSession 请求日志。

static char gNBAGCTracePath[1024];

static void NBAGCTraceInitPath(void) {
    if (gNBAGCTracePath[0]) return;
    NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *doc = dirs.firstObject;
    if (doc) {
        strlcpy(gNBAGCTracePath, [[doc stringByAppendingPathComponent:@"nbagc_trace.log"] UTF8String],
                sizeof(gNBAGCTracePath));
    }
}

static void NBAGCLog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"%s %@", kNBAGCTag, msg);
    NBAGCTraceInitPath();
    if (!gNBAGCTracePath[0]) return;
    FILE *fp = fopen(gNBAGCTracePath, "a");
    if (!fp) return;
    // 超过 1.5MB 直接清空重来，防止无限增长
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    if (sz > 1536 * 1024) {
        fclose(fp);
        fp = fopen(gNBAGCTracePath, "w");
        if (!fp) return;
    }
    fprintf(fp, "%s %s\n", [[NSDate date] description].UTF8String, msg.UTF8String);
    fclose(fp);
}

#pragma mark NSURLSession 追踪

@interface NSURLSession (NBAGCTrace)
@end

@implementation NSURLSession (NBAGCTrace)

+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Class c = objc_getClass("NSURLSession");
        if (!c) return;
        SEL orig = sel_registerName("dataTaskWithRequest:completionHandler:");
        SEL mine = sel_registerName("nbagc_dataTaskWithRequest:completionHandler:");
        Method m1 = class_getInstanceMethod(c, orig);
        Method m2 = class_getInstanceMethod(c, mine);
        if (m1 && m2) {
            method_exchangeImplementations(m1, m2);
            NBAGCLog(@"%s NSURLSession dataTaskWithRequest:completionHandler: swizzled", kNBAGCTag);
        } else {
            NBAGCLog(@"%s NSURLSession swizzle skipped (m1=%p m2=%p)", kNBAGCTag, m1, m2);
        }
    });
}

- (NSURLSessionDataTask *)nbagc_dataTaskWithRequest:(NSURLRequest *)request
                                  completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    NSURL *url = request.URL;
    NSString *method = request.HTTPMethod ?: @"GET";
    NSData *body = request.HTTPBody;
    if (body.length > 512) body = [body subdataWithRange:NSMakeRange(0, 512)];
    NBAGCLog(@"REQ %@ %@ body(%lu)=%@", method, url.absoluteString,
             (unsigned long)(request.HTTPBody ? request.HTTPBody.length : 0),
             body.length ? (id)body : (id)@"");
    if (!completionHandler) {
        return [self nbagc_dataTaskWithRequest:request completionHandler:nil];
    }
    void (^wrapped)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *response, NSError *error) {
        NSInteger code = -1;
        if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
            code = [(NSHTTPURLResponse *)response statusCode];
        }
        NSData *head = data.length > 256 ? [data subdataWithRange:NSMakeRange(0, 256)] : data;
        NBAGCLog(@"RSP %@ -> status=%ld len=%lu err=%@ head=%@",
                 url.absoluteString, (long)code, (unsigned long)data.length, error,
                 head.length ? (id)head : (id)@"");
        completionHandler(data, response, error);
    };
    return [self nbagc_dataTaskWithRequest:request completionHandler:wrapped];
}

@end

#pragma mark - 安装

static void NBAGCSwizzleClassMethod(Class cls, const char *name, IMP newImp, IMP *outOld) {
    if (!cls) {
        NBAGCLog(@"%s class nil for +%s", kNBAGCTag, name);
        return;
    }
    SEL sel = sel_registerName(name);
    Method m = class_getClassMethod(cls, sel);
    if (!m) {
        NBAGCLog(@"%s class method %s not found on %s", kNBAGCTag, name, class_getName(cls));
        return;
    }
    IMP old = method_setImplementation(m, newImp);
    if (outOld) *outOld = old;
    NBAGCLog(@"%s hooked +[%s %s]", kNBAGCTag, class_getName(cls), name);
}

static void NBAGCSwizzleInstanceMethod(Class cls, const char *name, IMP newImp, IMP *outOld) {
    if (!cls) {
        NBAGCLog(@"%s class nil for -%s", kNBAGCTag, name);
        return;
    }
    SEL sel = sel_registerName(name);
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) {
        NBAGCLog(@"%s instance method %s not found on %s", kNBAGCTag, name, class_getName(cls));
        return;
    }
    IMP old = method_setImplementation(m, newImp);
    if (outOld) *outOld = old;
    NBAGCLog(@"%s hooked -[%s %s]", kNBAGCTag, class_getName(cls), name);
}

static void NBAGCInstall(void) {
    @autoreleasepool {
        // GameKit
        Class gkLocal = NBAGCFindClass("GKLocalPlayer",
                                       "/System/Library/Frameworks/GameKit.framework/GameKit");
        if (gkLocal) {
            NBAGCSwizzleClassMethod(gkLocal, "localPlayer", (IMP)nb_hook_localPlayer, (IMP *)&gOrig_localPlayer);
            NBAGCSwizzleClassMethod(gkLocal, "local", (IMP)nb_hook_local, (IMP *)&gOrig_local);
            // v6: 真实实例兜底
            NBAGCSwizzleInstanceMethod(gkLocal, "isAuthenticated", (IMP)nb_real_isAuthenticated, &gOrig_real_isAuthenticated);
            NBAGCSwizzleInstanceMethod(gkLocal, "setAuthenticateHandler:", (IMP)nb_real_setAuthenticateHandler, &gOrig_real_setAuthHandler);
            NBAGCSwizzleInstanceMethod(gkLocal, "fetchItemsForIdentityVerificationSignature:", (IMP)nb_real_fetchItems, &gOrig_real_fetchItems);
        } else {
            NBAGCLog(@"%s GKLocalPlayer not found (GameKit not loaded?)", kNBAGCTag);
        }

        // v6: 拦截所有 GameKit 界面展示 + 记录原生 UIAlert
        Class uivc = objc_getClass("UIViewController");
        NBAGCSwizzleInstanceMethod(uivc, "presentViewController:animated:completion:",
                                   (IMP)nb_hook_presentVC, &gOrig_presentVC);
        Class alertC = objc_getClass("UIAlertController");
        NBAGCSwizzleClassMethod(alertC, "alertControllerWithTitle:message:preferredStyle:",
                                (IMP)nb_hook_alertFactory, &gOrig_alertFactory_factory);

        // 主二进制内的两个 Game Center 管理类
        Class gcMgr = objc_getClass("GAMECENTER_MANAGER");
        NBAGCSwizzleInstanceMethod(gcMgr, "doneGameCenterAuthentication:", (IMP)nb_hook_gcDoneAuth, &gOrig_gcDoneAuth);

        Class vcMgr = objc_getClass("VCONLINE_GAMECENTER_MANAGER");
        NBAGCSwizzleInstanceMethod(vcMgr, "doneGameCenterAuthentication:", (IMP)nb_hook_vcDoneAuth, &gOrig_vcDoneAuth);
        NBAGCSwizzleInstanceMethod(vcMgr, "verifyPlayer:publicKeyUrl:signature:salt:timestamp:", (IMP)nb_hook_vcVerifyPlayer, &gOrig_vcVerifyPlayer);

        // App Attest（DeviceCheck）
        Class dc = NBAGCFindClass("DCAppAttestService",
                                  "/System/Library/Frameworks/DeviceCheck.framework/DeviceCheck");
        if (dc) {
            NBAGCSwizzleClassMethod(dc, "isSupported", (IMP)nb_hook_dc_isSupported, NULL);
            NBAGCSwizzleInstanceMethod(dc, "generateKeyWithCompletionHandler:", (IMP)nb_hook_dc_generateKey, NULL);
            NBAGCSwizzleInstanceMethod(dc, "attestKey:clientDataHash:completionHandler:", (IMP)nb_hook_dc_attestKey, NULL);
            NBAGCSwizzleInstanceMethod(dc, "generateAssertion:clientDataHash:completionHandler:", (IMP)nb_hook_dc_generateAssertion, NULL);
        } else {
            NBAGCLog(@"%s DCAppAttestService not found", kNBAGCTag);
        }

        // GKAchievement
        Class ach = objc_getClass("GKAchievement");
        NBAGCSwizzleInstanceMethod(ach, "reportAchievementWithCompletionHandler:", (IMP)nb_hook_reportAchievement, NULL);
        NBAGCSwizzleClassMethod(ach, "reportAchievements:withCompletionHandler:", (IMP)nb_hook_reportAchievements, NULL);
        NBAGCSwizzleClassMethod(ach, "loadAchievementsWithCompletionHandler:", (IMP)nb_hook_loadAchievements, NULL);

        // GKScore
        Class score = objc_getClass("GKScore");
        NBAGCSwizzleInstanceMethod(score, "reportScoreWithCompletionHandler:", (IMP)nb_hook_reportScore, NULL);
        NBAGCSwizzleClassMethod(score, "reportScores:withCompletionHandler:", (IMP)nb_hook_reportScores, NULL);

        // GKLeaderboard
        Class lb = objc_getClass("GKLeaderboard");
        NBAGCSwizzleInstanceMethod(lb, "loadScoresWithCompletionHandler:", (IMP)nb_hook_loadScores, NULL);
        NBAGCSwizzleClassMethod(lb, "loadLeaderboardsWithCompletionHandler:", (IMP)nb_hook_loadLeaderboards, NULL);

        NBAGCTraceExtraGameKit();

        NBAGCLog(@"installed. bundle=%@ (v6: present-block + real GKLocalPlayer guard + GC show* static ret)", [[NSBundle mainBundle] bundleIdentifier]);
    }
}

__attribute__((constructor))
static void NBAGCInit(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NBAGCInstall();
    });
}
