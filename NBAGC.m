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
#include <mach/mach.h>
#include <mach/thread_act.h>
#include <mach/vm_map.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <unistd.h>
#include <time.h>

// 自包含定义 ARM64 thread state，避开 iOS SDK 私有头路径差异。
// 标准 AAPCS64 布局：x0..x28 (29*8=232) + fp(x29) + lr(x30) + sp + pc + cpsr + pad。
typedef struct {
    uint64_t __x[29];
    uint64_t __fp;
    uint64_t __lr;
    uint64_t __sp;
    uint64_t __pc;
    uint32_t __cpsr;
    uint32_t __pad;
} nb_arm_thread_state64_t;
#define NB_ARM_THREAD_STATE64 6          // ARM_THREAD_STATE64 flavor
#define NB_ARM_THREAD_STATE64_COUNT ((mach_msg_type_number_t)(sizeof(nb_arm_thread_state64_t)/sizeof(uint32_t)))

static const char *kNBAGCTag = "[NBAGC]";

static void NBAGCLog(NSString *fmt, ...);
static void NBAGCInstallV10Sampler(void);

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

static int gNBAGCLocalResolveCalls = 0;
static void NBAGCLogLocalResolve(const char *which) {
    int n = __sync_add_and_fetch(&gNBAGCLocalResolveCalls, 1);
    if (n <= 30 || (n % 200) == 0) {
        NBAGCLog(@"%s +[GKLocalPlayer %s] -> fake (call #%d)", kNBAGCTag, which, n);
    }
}

static GKLocalPlayer *nb_hook_localPlayer(id self, SEL _cmd) {
    NBAGCLogLocalResolve("localPlayer");
    return (GKLocalPlayer *)[NBAGCFakeLocalPlayer shared];
}

static GKLocalPlayer *nb_hook_local(id self, SEL _cmd) {
    NBAGCLogLocalResolve("local");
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

static int gNBAGCRealIsAuthCalls = 0;
static BOOL nb_real_isAuthenticated(id self, SEL _cmd) {
    int n = __sync_add_and_fetch(&gNBAGCRealIsAuthCalls, 1);
    if (n <= 30 || (n % 200) == 0) {
        NBAGCLog(@"real GKLocalPlayer -isAuthenticated -> YES (call #%d)", n);
    }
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
    // 超过 4MB 直接清空重来，防止无限增长
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    if (sz > 4096 * 1024) {
        fclose(fp);
        fp = fopen(gNBAGCTracePath, "w");
        if (!fp) return;
    }
    fprintf(fp, "%s %s\n", [[NSDate date] description].UTF8String, msg.UTF8String);
    fclose(fp);
}

#pragma mark - v10：主线程调用栈采样（动态定位弹窗真实函数，不改 __TEXT）

// 设计：后台线程周期性 suspend 主线程，读 ARM64 寄存器（pc/x29(fp)/x30(lr)），
// 沿 frame pointer 链 unwind，只记录落在主二进制 __TEXT 的返回地址，转成静态 VA。
// 完全不写内存、不 hook 业务、不 objc_retain 任何裸指针 —— 规避 v3(代码页)/v7(retain) 闪退。
// 触发窗口：用户在主菜单点「辉煌生涯」等入口弹窗的那一刻，采样线程会抓到
// VCUSERS::ShowSignInDialog 及其上游调用者的栈帧。

static mach_port_t gNBAGCMainThread = MACH_PORT_NULL;
static uintptr_t gNBAGCImageBase = 0;      // 主二进制运行时 slide（__TEXT vmaddr 0x100000000 对应）
static uintptr_t gNBAGCTextSize = 0xb924000;
static char gNBAGCStackPath[1024];
static volatile int gNBAGCSampling = 0;

static void NBAGCStackInit(void) {
    gNBAGCMainThread = mach_thread_self();  // constructor 在主线程执行 → 拿到主线程 port
    gNBAGCImageBase = (uintptr_t)_dyld_get_image_vmaddr_slide(0);
    NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *doc = dirs.firstObject;
    if (doc) {
        strlcpy(gNBAGCStackPath,
                [[doc stringByAppendingPathComponent:@"nbagc_stack.log"] UTF8String],
                sizeof(gNBAGCStackPath));
    }
}

// 沿 FP 链 unwind 最多 depth 层，把每个返回地址写进 out[]。
// 只读寄存器与栈内存，不写任何字节。
static int NBAGCUnwindFP(uintptr_t pc, uintptr_t fp, uintptr_t lr,
                         uintptr_t *out, int maxDepth) {
    int n = 0;
    if (gNBAGCImageBase == 0) return 0;
    uintptr_t textLo = 0x100000000 + gNBAGCImageBase;
    uintptr_t textHi = textLo + gNBAGCTextSize;

    // 第二帧用 pc（当前执行点），第三帧用 lr（直接调用者）
    if (pc >= textLo && pc < textHi) { out[n++] = pc - gNBAGCImageBase; if (n >= maxDepth) return n; }
    if (lr >= textLo && lr < textHi) { out[n++] = lr - gNBAGCImageBase; if (n >= maxDepth) return n; }

    // AAPCS64: [fp] = 上一帧 fp, [fp+8] = 上一帧返回地址(lr)
    for (int i = 0; i < 48 && fp > 0x100000 && n < maxDepth; i++) {
        uintptr_t nextfp = 0, ret = 0;
        vm_size_t outSz = 0;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)fp,
                              8, (vm_address_t)&nextfp, &outSz) != KERN_SUCCESS || outSz != 8) break;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)(fp + 8),
                              8, (vm_address_t)&ret, &outSz) != KERN_SUCCESS || outSz != 8) break;
        if (nextfp <= fp) break;                 // FP 链必须单调递增
        if (ret >= textLo && ret < textHi) {
            out[n++] = ret - gNBAGCImageBase;
            if (n >= maxDepth) break;
        }
        fp = nextfp;
    }
    return n;
}

// v10d：剥离 PAC 签名后判断地址是否落在主二进制 __TEXT。
// iOS arm64e 的栈上返回地址带 PAC（高位签名），直接比较范围会被过滤掉；
// 低 36/40/48 位包含真实 VA，逐级掩码尝试即可还原。
static uintptr_t NBAGCPACStrip(uintptr_t v, uintptr_t textLo, uintptr_t textHi,
                               uintptr_t slide, int *hit) {
    static const uint64_t masks[] = {
        0x0000000FFFFFFFFFULL,  // 36-bit iOS user VA
        0x000000FFFFFFFFFFULL,  // 40-bit
        0x0000FFFFFFFFFFFFULL,  // 48-bit
    };
    if (v >= textLo && v < textHi) { *hit = 1; return v - slide; }
    for (int i = 0; i < 3; i++) {
        uintptr_t c = v & (uintptr_t)masks[i];
        if (c >= textLo && c < textHi) { *hit = 1; return c - slide; }
    }
    *hit = 0;
    return 0;
}

// v10c/v10d：不依赖 FP 链，直接扫描主线程栈内存。
// 即使业务函数编译时用了 -fomit-frame-pointer，返回地址仍然保存在栈上；
// v10d 增加 PAC 剥离，避免带签名的返回地址被范围过滤掉。
static int NBAGCScanStack(uintptr_t pc, uintptr_t sp, uintptr_t lr,
                          uintptr_t *out, int maxDepth) {
    int n = 0;
    if (gNBAGCImageBase == 0) return 0;
    uintptr_t textLo = 0x100000000 + gNBAGCImageBase;
    uintptr_t textHi = textLo + gNBAGCTextSize;

    int hit = 0;
    uintptr_t va = NBAGCPACStrip(pc, textLo, textHi, gNBAGCImageBase, &hit);
    if (hit) { out[n++] = va; if (n >= maxDepth) return n; }
    hit = 0;
    va = NBAGCPACStrip(lr, textLo, textHi, gNBAGCImageBase, &hit);
    if (hit) { out[n++] = va; if (n >= maxDepth) return n; }

    // 从 SP 开始扫 32KB 栈内存。栈上保存所有调用者的返回地址，
    // 即使没有 FP 链也能找到真实业务函数。
    enum { STACK_SCAN_BYTES = 32768 };
    uint8_t buf[STACK_SCAN_BYTES];
    vm_size_t outSz = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)sp,
                                         sizeof(buf), (vm_address_t)buf, &outSz);
    if (kr != KERN_SUCCESS || outSz < 16) return n;
    int words = (int)(outSz / 8);
    for (int i = 0; i < words && n < maxDepth; i++) {
        uintptr_t v = 0;
        memcpy(&v, buf + i * 8, 8);
        hit = 0;
        va = NBAGCPACStrip(v, textLo, textHi, gNBAGCImageBase, &hit);
        if (!hit) continue;
        int dup = 0;
        for (int j = 0; j < n; j++) {
            if (out[j] == va) { dup = 1; break; }
        }
        if (!dup) out[n++] = va;
    }
    return n;
}

static void *NBAGCSampleThread(void *arg) {
    (void)arg;
    uintptr_t frames[48];
    // v10c：栈扫描不依赖 FP 链；20ms 一次，控制日志量
    while (gNBAGCSampling) {
        usleep(20000);  // 20ms 一次
        if (gNBAGCMainThread == MACH_PORT_NULL) break;
        if (thread_suspend(gNBAGCMainThread) != KERN_SUCCESS) continue;

        uintptr_t pc = 0, sp = 0, lr = 0;
        nb_arm_thread_state64_t state;
        mach_msg_type_number_t count = NB_ARM_THREAD_STATE64_COUNT;
        kern_return_t kr = thread_get_state(gNBAGCMainThread, NB_ARM_THREAD_STATE64,
                                            (thread_state_t)&state, &count);
        if (kr == KERN_SUCCESS) {
            pc = (uintptr_t)state.__pc;
            sp = (uintptr_t)state.__sp;
            lr = (uintptr_t)state.__lr;   // x30
        }
        int n = 0;
        if (kr == KERN_SUCCESS) n = NBAGCScanStack(pc, sp, lr, frames, 48);
        thread_resume(gNBAGCMainThread);

        // v10c：栈扫描不依赖 FP 链，至少 1 个主二进制地址就记录。
        // 每样本最多 48 个去重 VA，20ms 一次，1 分钟约 2-3MB。
        if (n >= 1 && gNBAGCStackPath[0]) {
            FILE *sf = fopen(gNBAGCStackPath, "a");
            if (sf) {
                fprintf(sf, "%ld", (long)time(NULL));
                for (int i = 0; i < n; i++) fprintf(sf, " %016lx", (unsigned long)frames[i]);
                fputc('\n', sf);
                fclose(sf);
            }
        }
    }
    return NULL;
}

static void NBAGCInstallV10Sampler(void) {
    NBAGCStackInit();
    if (!gNBAGCStackPath[0]) {
        NBAGCLog(@"%s v10 sampler: no Documents path, skip", kNBAGCTag);
        return;
    }
    gNBAGCSampling = 1;
    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int rc = pthread_create(&th, &attr, NBAGCSampleThread, NULL);
    pthread_attr_destroy(&attr);
    NBAGCLog(@"%s v10 stack sampler STARTED rc=%d base=%#lx path=%s",
             kNBAGCTag, rc, (unsigned long)gNBAGCImageBase, gNBAGCStackPath);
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

#pragma mark - v7：纯诊断探针（只记录，不改业务行为）

// 目标：确认 v6 之后仍弹「请登录 Game Center 以继续。」时，C++ 主用户流程卡在哪一步：
//   1. VCONLINE_GAMECENTER_MANAGER registerEventHandler 注册的 8 个 NSNotification 有没有发出来；
//   2. SetupEventCallbackEvent 的 userInfo[@"eventCallback"] 是否送进
//      GAMECENTER_MANAGER handleSetupEventCallback:（VCONLINE 同名方法体只有一条 ret）；
//   3. GAMECENTER_MANAGER.eventCallback 到底有没有被装上（setEventCallback: 是否被调用）；
//   4. invokeEventCallback:@"AUTHENTICATED" 时 eventCallback 是 SET 还是 nil；
//   5. getUser:fromPlayer: 填进 C++ 用户结构里的 id/alias 是不是假身份的值。
// 全部只做 swizzle 包装 + 日志，不修改任何返回值/业务逻辑。

static NSString *NBAGCClassOf(id o) {
    if (!o) return @"(nil)";
    @try { return NSStringFromClass([o class]); } @catch (id e) { return @"(?)"; }
}

static NSString *NBAGCBriefShallow(id o) {
    if (!o) return @"nil";
    @try {
        if ([o isKindOfClass:[NSString class]]) {
            NSString *s = (NSString *)o;
            return s.length > 120 ? [[s substringToIndex:120] stringByAppendingString:@"..."] : s;
        }
        if ([o isKindOfClass:[NSData class]]) {
            return [NSString stringWithFormat:@"NSData(%lu)", (unsigned long)[(NSData *)o length]];
        }
        if ([o isKindOfClass:[NSNumber class]]) {
            return [o description];
        }
        return NSStringFromClass([o class]);
    } @catch (id e) {
        return @"(err)";
    }
}

static NSString *NBAGCBrief(id o) {
    if (!o) return @"(nil)";
    @try {
        if ([o isKindOfClass:[NSDictionary class]]) {
            NSDictionary *dict = (NSDictionary *)o;
            NSMutableArray *parts = [NSMutableArray array];
            for (id k in dict) {
                id v = dict[k];
                [parts addObject:[NSString stringWithFormat:@"%@=%@", NBAGCBriefShallow(k), NBAGCBriefShallow(v)]];
            }
            return [NSString stringWithFormat:@"{%@}", [parts componentsJoinedByString:@", "]];
        }
        if ([o isKindOfClass:[NSString class]] || [o isKindOfClass:[NSData class]] || [o isKindOfClass:[NSNumber class]]) {
            return NBAGCBriefShallow(o);
        }
        NSString *d = nil;
        @try { d = [o description]; } @catch (id e) { d = nil; }
        if (!d) d = @"";
        if (d.length > 200) d = [[d substringToIndex:200] stringByAppendingString:@"..."];
        return [NSString stringWithFormat:@"%@:%@", NSStringFromClass([o class]), d];
    } @catch (id e) {
        return @"(brief-err)";
    }
}

// 读 GAMECENTER_MANAGER.eventCallback。
// v8 修正：这是裸 64 位 C 函数指针（getter 只有 ldr x0,[x0,#0x58]; ret），不是 ObjC 对象。
// 不能走 KVC / 不能让返回值进 ARC 的 id 通道（会把代码地址当对象 retain），一律 void *。
static void *NBAGCGetEventCallbackRaw(id mgr) {
    if (!mgr) return NULL;
    @try {
        Class cls = object_getClass(mgr);
        SEL sel = sel_registerName("eventCallback");
        IMP imp = class_getMethodImplementation(cls, sel);
        if (!imp) return NULL;
        return ((void *(*)(id, SEL))imp)(mgr, sel);
    } @catch (id e) {
        return NULL;
    }
}

static BOOL NBAGCIsNoisyNotification(NSString *name) {
    if (name.length == 0) return NO;
    static NSArray *prefixes;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        prefixes = @[@"UIKeyboard", @"UIApplication", @"UIScene", @"UIWindow", @"UIText",
                     @"NSLocale", @"NSCurrentLocale", @"NSSystemTimeZone", @"NSUserDefaults",
                     @"AVAudioSession", @"AVPlayer", @"MPNowPlaying", @"UISystemKeyboard",
                     @"_UI", @"NSManagedObjectContext", @"NSThread", @"WebKit",
                     @"UIStatusBar", @"UIScreen", @"UIViewController", @"NSHTTPCookie",
                     @"GK", @"NSExtension", @"CloudKit", @"NSFileCoordinator"];
    });
    for (NSString *p in prefixes) {
        if ([name hasPrefix:p]) return YES;
    }
    return NO;
}

// v8：NC swizzle 与 v7 崩溃无关（根因是探针形参类型），保留它但只落盘游戏/GC 相关通知名，
// 避免每轮 500+ 行 UIKit/AVFoundation 通知噪声把关键行淹掉。
static BOOL NBAGCIsGameNotification(NSString *name) {
    if (name.length == 0) return NO;
    if ([name rangeOfString:@"Event"].location != NSNotFound) return YES;
    if ([name rangeOfString:@"GameCenter"].location != NSNotFound) return YES;
    if ([name rangeOfString:@"Gamecenter"].location != NSNotFound) return YES;
    return NO;
}

static IMP gOrig_nc_post3;
static IMP gOrig_nc_post2;
static IMP gOrig_nc_addObs;
static IMP gOrig_nc_addObsBlock;

static void nb_trace_nc_post3(id self, SEL _cmd, NSString *name, id object, id userInfo) {
    if (!NBAGCIsNoisyNotification(name) && NBAGCIsGameNotification(name)) {
        NBAGCLog(@"ncPost3 name=%@ obj=%@ userInfo=%@",
                 name ?: @"(nil)", NBAGCClassOf(object), NBAGCBrief(userInfo));
    }
    if (gOrig_nc_post3) ((void (*)(id, SEL, id, id, id))gOrig_nc_post3)(self, _cmd, name, object, userInfo);
}

static void nb_trace_nc_post2(id self, SEL _cmd, NSString *name, id object) {
    if (!NBAGCIsNoisyNotification(name) && NBAGCIsGameNotification(name)) {
        NBAGCLog(@"ncPost2 name=%@ obj=%@", name ?: @"(nil)", NBAGCClassOf(object));
    }
    if (gOrig_nc_post2) ((void (*)(id, SEL, id, id))gOrig_nc_post2)(self, _cmd, name, object);
}

static void nb_trace_nc_addObs(id self, SEL _cmd, id observer, SEL sel, NSString *name, id object) {
    if (NBAGCIsGameNotification(name)) {
        NBAGCLog(@"ncAddObserver observer=%@ sel=%@ name=%@ obj=%@",
                 NBAGCClassOf(observer), sel ? NSStringFromSelector(sel) : @"(null)",
                 name ?: @"(nil)", NBAGCClassOf(object));
    }
    if (gOrig_nc_addObs) ((void (*)(id, SEL, id, SEL, id, id))gOrig_nc_addObs)(self, _cmd, observer, sel, name, object);
}

static id nb_trace_nc_addObsBlock(id self, SEL _cmd, NSString *name, id object, id queue, id block) {
    if (NBAGCIsGameNotification(name)) {
        NBAGCLog(@"ncAddObserverBlock name=%@ obj=%@ queue=%@ block=%p",
                 name ?: @"(nil)", NBAGCClassOf(object), NBAGCClassOf(queue), (__bridge void *)block);
    }
    if (gOrig_nc_addObsBlock) {
        return ((id (*)(id, SEL, id, id, id, id))gOrig_nc_addObsBlock)(self, _cmd, name, object, queue, block);
    }
    return nil;
}

#pragma mark v7/v8: GAMECENTER_MANAGER 事件回调探针

static IMP gOrig_gc_setEventCallback;
static IMP gOrig_gc_handleSetup;
static IMP gOrig_gc_invoke;
static IMP gOrig_gc_getUser;
static IMP gOrig_gc_handleAuthPlayer;

// v8 修正：setEventCallback: 原实现只有 `str x2,[x0,#0x58]; ret`，参数是裸函数指针不是对象。
// v7 写成 `id cb` 导致 ARC 入口自动 objc_retain(cb) → 把代码地址当对象读 isa → SIGSEGV（3 份 .ips 已证实）。
static void nb_trace_gc_setEventCallback(id self, SEL _cmd, void *cb) {
    NBAGCLog(@"GC_MGR setEventCallback: cb=%p (%@)", cb, cb ? @"SET" : @"nil");
    if (gOrig_gc_setEventCallback) ((void (*)(id, SEL, void *))gOrig_gc_setEventCallback)(self, _cmd, cb);
}

static void nb_trace_gc_handleSetup(id self, SEL _cmd, id note) {
    void *before = NBAGCGetEventCallbackRaw(self);
    NBAGCLog(@"GC_MGR handleSetupEventCallback: ENTER note=%@ cbBefore=%p", NBAGCBrief(note), before);
    if (gOrig_gc_handleSetup) ((void (*)(id, SEL, id))gOrig_gc_handleSetup)(self, _cmd, note);
    void *after = NBAGCGetEventCallbackRaw(self);
    NBAGCLog(@"GC_MGR handleSetupEventCallback: EXIT cbAfter=%p", after);
}

// v8 修正：原实现 `br x2` 直接调 eventCallback(name, data)，name 是 C 字符串（"AUTHENTICATED"），
// data 是栈上 C 结构指针；两者都不是 ObjC 对象，形参必须 void*/const char*。
static void nb_trace_gc_invoke(id self, SEL _cmd, const char *name, void *data) {
    void *cb = NBAGCGetEventCallbackRaw(self);
    NBAGCLog(@"GC_MGR invokeEventCallback name=%s data=%p cb=%p",
             name ?: "(null)", data, cb);
    if (gOrig_gc_invoke) ((void (*)(id, SEL, const char *, void *))gOrig_gc_invoke)(self, _cmd, name, data);
}

static void nb_trace_gc_getUser(id self, SEL _cmd, void *buf, id player) {
    if (gOrig_gc_getUser) ((void (*)(id, SEL, void *, id))gOrig_gc_getUser)(self, _cmd, buf, player);
    NBAGCLog(@"GC_MGR getUser:fromPlayer: player=%@ buf0='%.120s'",
             player ? NBAGCBrief(player) : @"(nil)", buf ? (const char *)buf : "");
}

static void nb_trace_gc_handleAuthPlayer(id self, SEL _cmd, id note) {
    NBAGCLog(@"GC_MGR handleAuthenticatePlayer: note=%@", NBAGCBrief(note));
    if (gOrig_gc_handleAuthPlayer) ((void (*)(id, SEL, id))gOrig_gc_handleAuthPlayer)(self, _cmd, note);
}

#pragma mark v7: VCONLINE_GAMECENTER_MANAGER 事件/身份探针

static IMP gOrig_vc_handleSetup;
static IMP gOrig_vc_handleAuthPlayer;
static IMP gOrig_vc_handleGenIdentity;
static IMP gOrig_vc_getUser;
static IMP gOrig_vc_registerHandler;

static void nb_trace_vc_handleSetup(id self, SEL _cmd, id note) {
    NBAGCLog(@"VC_MGR handleSetupEventCallback: note=%@ (body is ret)", NBAGCBrief(note));
    if (gOrig_vc_handleSetup) ((void (*)(id, SEL, id))gOrig_vc_handleSetup)(self, _cmd, note);
}

static void nb_trace_vc_handleAuthPlayer(id self, SEL _cmd, id note) {
    NBAGCLog(@"VC_MGR handleAuthenticatePlayer: note=%@", NBAGCBrief(note));
    if (gOrig_vc_handleAuthPlayer) ((void (*)(id, SEL, id))gOrig_vc_handleAuthPlayer)(self, _cmd, note);
}

static void nb_trace_vc_handleGenIdentity(id self, SEL _cmd, id note) {
    NBAGCLog(@"VC_MGR handleGenerateIdentity: note=%@", NBAGCBrief(note));
    if (gOrig_vc_handleGenIdentity) ((void (*)(id, SEL, id))gOrig_vc_handleGenIdentity)(self, _cmd, note);
}

static void nb_trace_vc_getUser(id self, SEL _cmd, void *buf, id player) {
    if (gOrig_vc_getUser) ((void (*)(id, SEL, void *, id))gOrig_vc_getUser)(self, _cmd, buf, player);
    NBAGCLog(@"VC_MGR getUser:fromPlayer: player=%@ buf0='%.100s'",
             player ? NBAGCBrief(player) : @"(nil)", buf ? (const char *)buf : "");
}

static void nb_trace_vc_registerHandler(id self, SEL _cmd) {
    NBAGCLog(@"VC_MGR registerEventHandler ENTER");
    if (gOrig_vc_registerHandler) ((void (*)(id, SEL))gOrig_vc_registerHandler)(self, _cmd);
    NBAGCLog(@"VC_MGR registerEventHandler EXIT");
}

static void NBAGCInstallV7Probes(void) {
    Class nc = objc_getClass("NSNotificationCenter");
    if (nc) {
        NBAGCSwizzleInstanceMethod(nc, "postNotificationName:object:userInfo:", (IMP)nb_trace_nc_post3, &gOrig_nc_post3);
        NBAGCSwizzleInstanceMethod(nc, "postNotificationName:object:", (IMP)nb_trace_nc_post2, &gOrig_nc_post2);
        NBAGCSwizzleInstanceMethod(nc, "addObserver:selector:name:object:", (IMP)nb_trace_nc_addObs, &gOrig_nc_addObs);
        NBAGCSwizzleInstanceMethod(nc, "addObserverForName:object:queue:usingBlock:", (IMP)nb_trace_nc_addObsBlock, &gOrig_nc_addObsBlock);
    } else {
        NBAGCLog(@"%s NSNotificationCenter not found", kNBAGCTag);
    }

    Class gcMgr = objc_getClass("GAMECENTER_MANAGER");
    if (gcMgr) {
        NBAGCSwizzleInstanceMethod(gcMgr, "setEventCallback:", (IMP)nb_trace_gc_setEventCallback, &gOrig_gc_setEventCallback);
        NBAGCSwizzleInstanceMethod(gcMgr, "handleSetupEventCallback:", (IMP)nb_trace_gc_handleSetup, &gOrig_gc_handleSetup);
        NBAGCSwizzleInstanceMethod(gcMgr, "invokeEventCallback:withData:", (IMP)nb_trace_gc_invoke, &gOrig_gc_invoke);
        NBAGCSwizzleInstanceMethod(gcMgr, "getUser:fromPlayer:", (IMP)nb_trace_gc_getUser, &gOrig_gc_getUser);
        NBAGCSwizzleInstanceMethod(gcMgr, "handleAuthenticatePlayer:", (IMP)nb_trace_gc_handleAuthPlayer, &gOrig_gc_handleAuthPlayer);
    }

    Class vcMgr = objc_getClass("VCONLINE_GAMECENTER_MANAGER");
    if (vcMgr) {
        NBAGCSwizzleInstanceMethod(vcMgr, "handleSetupEventCallback:", (IMP)nb_trace_vc_handleSetup, &gOrig_vc_handleSetup);
        NBAGCSwizzleInstanceMethod(vcMgr, "handleAuthenticatePlayer:", (IMP)nb_trace_vc_handleAuthPlayer, &gOrig_vc_handleAuthPlayer);
        NBAGCSwizzleInstanceMethod(vcMgr, "handleGenerateIdentity:", (IMP)nb_trace_vc_handleGenIdentity, &gOrig_vc_handleGenIdentity);
        NBAGCSwizzleInstanceMethod(vcMgr, "getUser:fromPlayer:", (IMP)nb_trace_vc_getUser, &gOrig_vc_getUser);
        NBAGCSwizzleInstanceMethod(vcMgr, "registerEventHandler", (IMP)nb_trace_vc_registerHandler, &gOrig_vc_registerHandler);
    }
}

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

        // v7: 诊断探针 —— 通知中心 + GC 事件回调链（v8 修正了裸指针形参：setEventCallback:/invokeEventCallback:withData:/读 eventCallback 全部 void*，NC 只记游戏相关通知名）
        NBAGCInstallV7Probes();

        // v10: 主线程调用栈采样器 —— 动态抓 ShowSignInDialog 真实地址（不改 __TEXT）
        NBAGCInstallV10Sampler();

        NBAGCLog(@"installed. bundle=%@ (v10d: stack scanner + PAC strip -> nbagc_stack.log)", [[NSBundle mainBundle] bundleIdentifier]);
    }
}

__attribute__((constructor))
static void NBAGCInit(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NBAGCInstall();
    });
}
