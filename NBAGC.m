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
#include <mach/vm_region.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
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
static void nb_v16_log_gcword(const char *where);
static void nb_v17_force_sigbit(const char *where);
static void NBAGCSwizzleClassMethod(Class cls, const char *name, IMP newImp, IMP *outOld);
static void NBAGCSwizzleInstanceMethod(Class cls, const char *name, IMP newImp, IMP *outOld);
// v23: 运行时观测 helper（纯读，不改行为）
static void nb_v23_log_block_invoke(const char *tag, void (^block)(NSData *, NSURLResponse *, NSError *));
static int  nb_v23_walk_stack(uint64_t *out, int max);
// v24: NSUserDefaults 读取门观测（纯读，不改行为）
static void NBAGCInstallV24ReadHooks(void);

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

// v18: 记录游戏对假对象发出的每一次消息（已实现方法 + 未实现转发），
// 用于定位 16:46:40 localPlayer#8/#9 之后到弹窗之间游戏到底问了什么。
static int gNBAGCV18FakeCalls = 0;
static void nb_v18_fake_call(NSString *sel) {
    int n = __sync_add_and_fetch(&gNBAGCV18FakeCalls, 1);
    if (n <= 200) NBAGCLog(@"v18 FAKECALL #%d %@", n, sel);
}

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

- (BOOL)isAuthenticated { nb_v18_fake_call(@"isAuthenticated"); return YES; }
- (BOOL)authenticated { nb_v18_fake_call(@"authenticated"); return YES; }
- (BOOL)isUnderage { return NO; }
- (BOOL)scopedIDsArePersistent { return YES; }
- (BOOL)multiplayerGamingRestricted { return NO; }
- (BOOL)isMultiplayerGamingRestricted { return NO; }
- (BOOL)isDefaultLeaderboardIdentifierSet { return YES; }
- (BOOL)areAllFriendsLoaded { return YES; }

#pragma mark 头像照片（v19：原实现走 forwardInvocation 不回调 → 游戏头像空白）

- (void)loadPhotoForSize:(NSInteger)size withCompletionHandler:(void (^)(UIImage *photo, NSError *error))completionHandler {
    nb_v18_fake_call(@"loadPhotoForSize");
    if (!completionHandler) return;
    UIImage *img = nil;
    @try {
        UIGraphicsBeginImageContextWithOptions(CGSizeMake(64, 64), NO, 1.0);
        [[UIColor colorWithRed:0.23 green:0.47 blue:0.85 alpha:1.0] setFill];
        UIRectFill(CGRectMake(0, 0, 64, 64));
        img = UIGraphicsGetImageFromCurrentImageContext();
        UIGraphicsEndImageContext();
    } @catch (id e) { img = nil; }
    dispatch_async(dispatch_get_main_queue(), ^{ completionHandler(img, nil); });
}

#pragma mark 身份信息

- (NSString *)alias { nb_v18_fake_call(@"alias"); return @"Player"; }
- (NSString *)displayName { nb_v18_fake_call(@"displayName"); return @"Player"; }
- (NSString *)playerID { nb_v18_fake_call(@"playerID"); return @"T:00000000000000000000000000000001"; }
- (NSString *)teamPlayerID { nb_v18_fake_call(@"teamPlayerID"); return @"T:00000000000000000000000000000001"; }
- (NSString *)gamePlayerID { nb_v18_fake_call(@"gamePlayerID"); return @"G:00000000000000000000000000000001"; }
- (NSString *)scopedPlayerID { nb_v18_fake_call(@"scopedPlayerID"); return @"G:00000000000000000000000000000001"; }
- (NSString *)teamIdentifier { return @"00000000000000000000000000000001"; }

#pragma mark authenticateHandler（游戏通过它拿“已认证”回调）

- (void (^)(UIViewController *, NSError *))authenticateHandler {
    nb_v18_fake_call(@"authenticateHandler(get)");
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
    NBAGCLog(@"v18 FAKEFWD sel=%@ retlen=%lu",
             NSStringFromSelector(invocation.selector), (unsigned long)len);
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

// v27 REAL-GC: recover UltimateFix's saved original +[GKLocalPlayer localPlayer] IMP.
// UltimateFix (NBA2K27.dylib) stored the real IMP at its __bss _orig_localPlayer:
// arm64 slice offset 0x86d8, arm64e slice offset 0xc228 (from image header).
static IMP gV27RealLocalPlayerIMP;
static int gV27RealPlayerCalls;
static int gV27LocalCalls;
static IMP gOrig_v27_fetchItems;

static void NBAGCV27ResolveRealLocalPlayer(void) {
    if (gV27RealLocalPlayerIMP) return;
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (!nm || !strstr(nm, "NBA2K27.dylib")) continue;
        const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!mh) continue;
        uint32_t sub = *(const uint32_t *)((const uint8_t *)mh + 8) & 0x00ffffffu;
        size_t off = (sub == 2) ? 0xc228 : 0x86d8;
        IMP imp = *(IMP const *)((const uint8_t *)mh + off);
        Dl_info di;
        memset(&di, 0, sizeof(di));
        int ok = dladdr((void *)imp, &di);
        const char *img = (ok && di.dli_fname) ? di.dli_fname : "?";
        const char *snm = (ok && di.dli_sname) ? di.dli_sname : "?";
        NBAGCLog(@"v28 RESOLVE image=%s sub=%u off=%#zx imp=%p dl=%d img=%s sym=%s",
                 nm, sub, off, (void *)imp, ok, img, snm);
        // v28: v27 只认 "GameKit" 是错的 —— 真 IMP 在 GameCenterFoundation（v27 日志 dladdr 实证）
        if (ok && (strstr(img, "GameKit") || strstr(img, "GameCenterFoundation"))) gV27RealLocalPlayerIMP = imp;
    }
    NBAGCLog(@"v28 RESOLVE done realIMP=%p", (void *)gV27RealLocalPlayerIMP);
}

static int gNBAGCLocalResolveCalls = 0;
static void NBAGCLogLocalResolve(const char *which) {
    int n = __sync_add_and_fetch(&gNBAGCLocalResolveCalls, 1);
    if (n <= 30 || (n % 200) == 0) {
        NBAGCLog(@"%s +[GKLocalPlayer %s] -> fake (call #%d)", kNBAGCTag, which, n);
        // v19：记录是谁在调 +localPlayer（返回地址栈，去符号由离线脚本用 _symcache 解析）
        @try {
            NSArray *st = [NSThread callStackReturnAddresses];
            NSUInteger m = st.count > 12 ? 12 : st.count;
            NSMutableString *sb = [NSMutableString stringWithCapacity:160];
            for (NSUInteger i = 0; i < m; i++) {
                [sb appendFormat:@"%llx ", (unsigned long long)[st[i] unsignedLongLongValue]];
            }
            NBAGCLog(@"v19 LSTACK #%d %s %@", n, which, sb);
        } @catch (id e) {
            NBAGCLog(@"v19 LSTACK #%d fail", n);
        }
    }
}

static __thread int gV29InRealCall = 0;

static GKLocalPlayer *nb_hook_localPlayer(id self, SEL _cmd) {
    if (!gV27RealLocalPlayerIMP) NBAGCV27ResolveRealLocalPlayer();
    if (gV27RealLocalPlayerIMP) {
        if (gV29InRealCall) {
            NBAGCLog(@"v29 REENTRY localPlayer -> fake (recursion guard)");
            return (GKLocalPlayer *)[NBAGCFakeLocalPlayer shared];
        }
        gV29InRealCall = 1;
        int n = __sync_add_and_fetch(&gV27RealPlayerCalls, 1);
        GKLocalPlayer *p = ((GKLocalPlayer *(*)(id, SEL))gV27RealLocalPlayerIMP)(self, sel_registerName("localPlayer"));
        NBAGCLog(@"v29 CALL localPlayer #%d ret p=%p class=%@", n, (__bridge void *)p,
                 p ? NSStringFromClass([p class]) : @"(nil)");
        if (p && (n <= 12 || (n % 200) == 0)) {
            NBAGCLog(@"v29 REAL localPlayer #%d isAuth=%d gid=%@ tid=%@ alias=%@",
                     n, (int)[p isAuthenticated],
                     [p gamePlayerID], [p teamPlayerID], [p alias]);
        }
        gV29InRealCall = 0;
        if (p) return p;
    }
    NBAGCLogLocalResolve("localPlayer");
    return (GKLocalPlayer *)[NBAGCFakeLocalPlayer shared];
}

static GKLocalPlayer *nb_hook_local(id self, SEL _cmd) {
    if (!gV27RealLocalPlayerIMP) NBAGCV27ResolveRealLocalPlayer();
    if (gV27RealLocalPlayerIMP) {
        if (gV29InRealCall) {
            NBAGCLog(@"v29 REENTRY local -> fake (recursion guard)");
            return (GKLocalPlayer *)[NBAGCFakeLocalPlayer shared];
        }
        gV29InRealCall = 1;
        int n = __sync_add_and_fetch(&gV27LocalCalls, 1);
        GKLocalPlayer *p = ((GKLocalPlayer *(*)(id, SEL))gV27RealLocalPlayerIMP)(self, sel_registerName("localPlayer"));
        NBAGCLog(@"v29 CALL local #%d ret p=%p class=%@", n, (__bridge void *)p,
                 p ? NSStringFromClass([p class]) : @"(nil)");
        if (p && (n <= 12 || (n % 200) == 0)) {
            NBAGCLog(@"v29 REAL local #%d isAuth=%d gid=%@", n, (int)[p isAuthenticated], [p gamePlayerID]);
        }
        gV29InRealCall = 0;
        if (p) return p;
    } else if (gOrig_local) {
        return gOrig_local(self, _cmd);
    }
    NBAGCLogLocalResolve("local");
    return (GKLocalPlayer *)[NBAGCFakeLocalPlayer shared];
}

// v27 REAL-GC: pass-through + log (不再强制 error=nil，保留真实认证错误给日志)
static void nb_hook_gcDoneAuth(id self, SEL _cmd, id error) {
    NBAGCLog(@"v27 -[GAMECENTER_MANAGER doneGameCenterAuthentication:%@] PASS-THRU", error);
    if (gOrig_gcDoneAuth) {
        ((void (*)(id, SEL, id))gOrig_gcDoneAuth)(self, _cmd, error);
    }
}

static void nb_hook_vcDoneAuth(id self, SEL _cmd, id error) {
    NBAGCLog(@"v27 -[VCONLINE_GAMECENTER_MANAGER doneGameCenterAuthentication:%@] PASS-THRU", error);
    if (gOrig_vcDoneAuth) {
        ((void (*)(id, SEL, id))gOrig_vcDoneAuth)(self, _cmd, error);
    }
}

// v27: run the real verifyPlayer, log only
static void nb_hook_vcVerifyPlayer(id self, SEL _cmd, id player, id publicKeyUrl, id signature, id salt, uint64_t timestamp) {
    NBAGCLog(@"v27(true) verifyPlayer player=%@ url=%@ saltLen=%lu sigLen=%lu ts=%llu",
             player, publicKeyUrl,
             (unsigned long)[(NSData *)salt length],
             (unsigned long)[(NSData *)signature length],
             (unsigned long long)timestamp);
    if (gOrig_vcVerifyPlayer) {
        ((void (*)(id, SEL, id, id, id, id, uint64_t))gOrig_vcVerifyPlayer)(
            self, _cmd, player, publicKeyUrl, signature, salt, timestamp);
    }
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

#pragma mark - v22：只记录不篡改的 DCAppAttestService 观测

// v21 探针已证实：这台真机 + 这份重签名包，真 App Attest 服务可用
// （generateKey -> keyId；attestKey -> 5865B；generateAssertion -> 142B，均无 error）。
// v22 撤掉 IsAppAttestPassed 强置后，游戏自己的 app-attest 脚本（gamecenter.vcc）应开始调用这里。
// 包装只打日志 + 把参数/结果原样转给真实实现，不做任何假数据。
static IMP gOrig_DC_isSupported = NULL;
static IMP gOrig_DC_generateKey = NULL;
static IMP gOrig_DC_attestKey = NULL;
static IMP gOrig_DC_generateAssertion = NULL;

static BOOL nb_v22_dc_isSupported(id self, SEL _cmd) {
    BOOL r = gOrig_DC_isSupported ? ((BOOL (*)(id, SEL))gOrig_DC_isSupported)(self, _cmd) : NO;
    NBAGCLog(@"v22 DC isSupported -> %d", (int)r);
    return r;
}

static void nb_v22_dc_generateKey(id self, SEL _cmd, void (^completion)(NSString *, NSError *)) {
    NBAGCLog(@"v22 DC generateKey called self=%@", NSStringFromClass(object_getClass(self)));
    if (!gOrig_DC_generateKey) { if (completion) completion(nil, nil); return; }
    ((void (*)(id, SEL, id))gOrig_DC_generateKey)(self, _cmd, ^(NSString *keyId, NSError *err) {
        NBAGCLog(@"v22 DC generateKey -> keyId=%@ err=%@", keyId, err);
        if (completion) completion(keyId, err);
    });
}

static void nb_v22_dc_attestKey(id self, SEL _cmd, id keyId, id clientDataHash, void (^completion)(NSData *, NSError *)) {
    NBAGCLog(@"v22 DC attestKey keyId=%@ hashLen=%lu",
             keyId, (unsigned long)[(NSData *)clientDataHash length]);
    if (!gOrig_DC_attestKey) { if (completion) completion(nil, nil); return; }
    ((void (*)(id, SEL, id, id, id))gOrig_DC_attestKey)(self, _cmd, keyId, clientDataHash,
                                                        ^(NSData *att, NSError *err) {
        NBAGCLog(@"v22 DC attestKey -> len=%lu err=%@", (unsigned long)att.length, err);
        if (completion) completion(att, err);
    });
}

static void nb_v22_dc_generateAssertion(id self, SEL _cmd, id keyId, id clientDataHash, void (^completion)(NSData *, NSError *)) {
    NBAGCLog(@"v22 DC generateAssertion keyId=%@ hashLen=%lu",
             keyId, (unsigned long)[(NSData *)clientDataHash length]);
    if (!gOrig_DC_generateAssertion) { if (completion) completion(nil, nil); return; }
    ((void (*)(id, SEL, id, id, id))gOrig_DC_generateAssertion)(self, _cmd, keyId, clientDataHash,
                                                                ^(NSData *as, NSError *err) {
        NBAGCLog(@"v22 DC generateAssertion -> len=%lu err=%@", (unsigned long)as.length, err);
        if (completion) completion(as, err);
    });
}

static void NBAGCInstallV22AttestTrace(void) {
    // 延迟 1 秒：DeviceCheck 框架可能还没被游戏 dlopen
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        Class dc = NBAGCFindClass("DCAppAttestService",
                                  "/System/Library/Frameworks/DeviceCheck.framework/DeviceCheck");
        if (!dc) { NBAGCLog(@"v22 DCAppAttestService not found"); return; }
        NBAGCSwizzleInstanceMethod(dc, "isSupported", (IMP)nb_v22_dc_isSupported, &gOrig_DC_isSupported);
        NBAGCSwizzleInstanceMethod(dc, "generateKeyWithCompletionHandler:", (IMP)nb_v22_dc_generateKey, &gOrig_DC_generateKey);
        NBAGCSwizzleInstanceMethod(dc, "attestKey:clientDataHash:completionHandler:", (IMP)nb_v22_dc_attestKey, &gOrig_DC_attestKey);
        NBAGCSwizzleInstanceMethod(dc, "generateAssertion:clientDataHash:completionHandler:", (IMP)nb_v22_dc_generateAssertion, &gOrig_DC_generateAssertion);
        id svc = nil;
        @try {
            svc = ((id (*)(id, SEL))objc_msgSend)((id)dc, sel_registerName("sharedService"));
        } @catch (id e) { svc = nil; }
        if (svc) {
            Class rc = object_getClass(svc);
            if (rc && rc != dc) {
                NBAGCSwizzleInstanceMethod(rc, "generateKeyWithCompletionHandler:", (IMP)nb_v22_dc_generateKey, &gOrig_DC_generateKey);
                NBAGCSwizzleInstanceMethod(rc, "attestKey:clientDataHash:completionHandler:", (IMP)nb_v22_dc_attestKey, &gOrig_DC_attestKey);
                NBAGCSwizzleInstanceMethod(rc, "generateAssertion:clientDataHash:completionHandler:", (IMP)nb_v22_dc_generateAssertion, &gOrig_DC_generateAssertion);
            }
        }
        NBAGCLog(@"v22 DC attest trace armed dc=%s", class_getName(dc));
    });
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
static int gV27IsAuthTrue = 0;
static int gV27IsAuthFalse = 0;
// v27 REAL-GC: 不再强置 YES —— 调真实现并记录 true/false 计数（证伪: 真 GC 已登录时 isAuthenticated 应为 1）
static BOOL nb_real_isAuthenticated(id self, SEL _cmd) {
    int n = __sync_add_and_fetch(&gNBAGCRealIsAuthCalls, 1);
    BOOL r = NO;
    if (gOrig_real_isAuthenticated) {
        r = ((BOOL (*)(id, SEL))gOrig_real_isAuthenticated)(self, _cmd);
    }
    if (r) __sync_add_and_fetch(&gV27IsAuthTrue, 1);
    else   __sync_add_and_fetch(&gV27IsAuthFalse, 1);
    if (n <= 30 || (n % 200) == 0) {
        NBAGCLog(@"v27 REAL -isAuthenticated -> %d (call #%d true=%d false=%d)",
                 r ? 1 : 0, n, gV27IsAuthTrue, gV27IsAuthFalse);
    }
    return r;
}

// v27 REAL-GC: 把 authenticateHandler 透传给 GameKit 真实现，让真 GC 认证跑起来；
// 包装 handler 记录回调时的 vc/error/isAuthenticated（证伪: 真登录时应为 vc=nil err=nil）
static void nb_real_setAuthenticateHandler(id self, SEL _cmd, id handler) {
    NBAGCLog(@"v27 REAL -setAuthenticateHandler:%p (pass-through to GameKit)", (__bridge void *)handler);
    if (!gOrig_real_setAuthHandler) {
        NBAGCLog(@"v27 REAL setAuthenticateHandler: NO ORIG IMP");
        return;
    }
    if (!handler) {
        ((void (*)(id, SEL, id))gOrig_real_setAuthHandler)(self, _cmd, nil);
        return;
    }
    void (^wrapped)(UIViewController *, NSError *) = ^(UIViewController *vc, NSError *err) {
        BOOL au = NO;
        if (gOrig_real_isAuthenticated) {
            au = ((BOOL (*)(id, SEL))gOrig_real_isAuthenticated)(self, sel_registerName("isAuthenticated"));
        }
        NBAGCLog(@"v27 authenticateHandler CB vc=%@ err=%@ isAuth=%d",
                 vc ? NSStringFromClass([vc class]) : @"(nil)", err, au ? 1 : 0);
        ((void (^)(UIViewController *, NSError *))handler)(vc, err);
    };
    ((void (*)(id, SEL, id))gOrig_real_setAuthHandler)(self, _cmd, [wrapped copy]);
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

// v27 REAL-GC: observe the real fetchItems completion without changing the result
static void nb_v27_fetchItems(id self, SEL _cmd, id completion) {
    NBAGCLog(@"v27 fetchItems ENTER self=%@ completion=%p", NSStringFromClass([self class]), (__bridge void *)completion);
    if (!gOrig_v27_fetchItems) {
        NBAGCLog(@"v27 fetchItems NO ORIG IMP");
        return;
    }
    if (!completion) {
        ((void (*)(id, SEL, id))gOrig_v27_fetchItems)(self, _cmd, completion);
        return;
    }
    void (^wrapped)(id, id, id, uint64_t, id) = ^(id pubUrl, id sig, id salt, uint64_t ts, id err) {
        NSData *sd = (NSData *)sig;
        NSData *sa = (NSData *)salt;
        NSData *head = sd.length > 16 ? [sd subdataWithRange:NSMakeRange(0, 16)] : sd;
        NBAGCLog(@"v27 fetchItems CB url=%@ sigLen=%lu saltLen=%lu ts=%llu err=%@ sig16=%@",
                 pubUrl, (unsigned long)sd.length, (unsigned long)sa.length,
                 (unsigned long long)ts, err, head ? (id)head : (id)@"-");
        ((void (^)(id, id, id, uint64_t, id))completion)(pubUrl, sig, salt, ts, err);
    };
    ((void (*)(id, SEL, id))gOrig_v27_fetchItems)(self, _cmd, [wrapped copy]);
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

// v12：触摸触发高速采样窗口 + 采样健康计数（每 5s 写一行到 trace，验证扫描器是否真的在工作）
// v13：burst 150→600 轮、2ms→1ms（≈600ms），每次触摸带编号；另加每样本 x0-x3 寄存器快照（R 行）
static volatile int gNBAGCBurst = 0;
static volatile int gNBAGCBurstSeq = 0;
static volatile int gNBAGCStatRounds = 0;
static volatile int gNBAGCStatWrites = 0;
static volatile int gNBAGCStatReadFail = 0;
static IMP gOrig_sendEvent = NULL;

// v14：弹窗文案内存扫描 —— 每次触摸后 3 秒（burst 结束、画面静置时）在独立线程
// 扫可写内存找本地化文案（UTF-8 / UTF-16LE 的「请登录」「以继续」），再反查引用它的
// 指针并 dump 周边结构。找到的是运行时对象（对话面板/文本控件），用于静态定位弹窗函数。
static volatile long gNBAGCScanAt = 0;     // epoch 秒；>0 表示计划在该时刻扫描
static volatile int gNBAGCScansDone = 0;   // 已完成扫描次数（上限 4）
static volatile int gNBAGCScanBusy = 0;

static void nb_touch_sendEvent(id self, SEL _cmd, UIEvent *event) {
    if (event && event.type == UIEventTypeTouches) {
        NSSet *touches = [event allTouches];
        int seq = __sync_add_and_fetch(&gNBAGCBurstSeq, 1);
        gNBAGCBurst = 600;   // v13: 600 轮 × 1ms ≈ 600ms 高速采样
        if (gNBAGCScansDone < 4) gNBAGCScanAt = (long)time(NULL) + 3;  // v14: 3s 后内存文本扫描
        double tx = -1.0, ty = -1.0;
        long ph = -1;
        @try {
            UITouch *t = [touches anyObject];
            if (t) {
                CGPoint p = [t locationInView:nil];
                tx = p.x; ty = p.y;
                ph = (long)t.phase;
            }
        } @catch (id e) { }
        NBAGCLog(@"TOUCH sendEvent touches=%lu phase=%ld x=%.0f y=%.0f -> burst#%d 600ms",
                 (unsigned long)touches.count, ph, tx, ty, seq);
        nb_v16_log_gcword("touch");
        nb_v17_force_sigbit("touch");
    }
    if (gOrig_sendEvent) ((void (*)(id, SEL, UIEvent *))gOrig_sendEvent)(self, _cmd, event);
}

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

// v10d：剥离 PAC 签名后判断地址是否落在主二进制 __text。
// v11：范围收紧到 __text 节区间（[0x100004a20, 0x103f9ad1c)，排除 header/stub/
// 方法列表等数据噪音），并要求 4 字节对齐（AArch64 指令必对齐）。
static const uintptr_t kNBAGCCodeLoOff = 0x4a20;      // __TEXT.__text 起始偏移
static const uintptr_t kNBAGCCodeSize  = 0x3f962fc;   // __text 大小

static uintptr_t NBAGCPACStrip(uintptr_t v, uintptr_t codeLo, uintptr_t codeHi,
                               uintptr_t slide, int *hit) {
    static const uint64_t masks[] = {
        0x0000000FFFFFFFFFULL,  // 36-bit iOS user VA
        0x000000FFFFFFFFFFULL,  // 40-bit
        0x0000FFFFFFFFFFFFULL,  // 48-bit
    };
    if (v >= codeLo && v < codeHi && (v & 3) == 0) { *hit = 1; return v - slide; }
    for (int i = 0; i < 3; i++) {
        uintptr_t c = v & (uintptr_t)masks[i];
        if (c >= codeLo && c < codeHi && (c & 3) == 0) { *hit = 1; return c - slide; }
    }
    *hit = 0;
    return 0;
}

// v11：扫描单个线程。pc/lr + SP 起 32KB 栈内存，收集落在 __text 的去重静态 VA。
static int NBAGCScanThreadStack(uintptr_t pc, uintptr_t sp, uintptr_t lr,
                                uintptr_t codeLo, uintptr_t codeHi,
                                uintptr_t *out, int maxDepth) {
    int n = 0;
    int hit = 0;
    uintptr_t va = NBAGCPACStrip(pc, codeLo, codeHi, gNBAGCImageBase, &hit);
    if (hit) out[n++] = va;
    hit = 0;
    va = NBAGCPACStrip(lr, codeLo, codeHi, gNBAGCImageBase, &hit);
    if (hit && n < maxDepth) out[n++] = va;

    enum { STACK_SCAN_BYTES = 32768 };
    uint8_t buf[STACK_SCAN_BYTES];
    vm_size_t outSz = 0;
    kern_return_t kr = KERN_FAILURE;
    // v12：v11 日志里大量样本只有 pc/lr 两帧 —— sp 靠近线程栈顶时 [sp, sp+32K)
    // 跨界导致整块 vm_read 失败。这里逐级减半重试，取栈顶以下最大的可读区间。
    for (vm_size_t want = sizeof(buf); want >= 512; want >>= 1) {
        kr = vm_read_overwrite(mach_task_self(), (vm_address_t)sp,
                               want, (vm_address_t)buf, &outSz);
        if (kr == KERN_SUCCESS && outSz >= 16) break;
        outSz = 0;
    }
    if (kr != KERN_SUCCESS || outSz < 16) { gNBAGCStatReadFail++; return n; }
    int words = (int)(outSz / 8);
    for (int i = 0; i < words && n < maxDepth; i++) {
        uintptr_t v = 0;
        memcpy(&v, buf + i * 8, 8);
        hit = 0;
        va = NBAGCPACStrip(v, codeLo, codeHi, gNBAGCImageBase, &hit);
        if (!hit) continue;
        int dup = 0;
        for (int j = 0; j < n; j++) {
            if (out[j] == va) { dup = 1; break; }
        }
        if (!dup) out[n++] = va;
    }
    return n;
}

// v11：全线程采样。
// v10d 实测：用户点击期间主线程栈上没有任何业务地址（主线程在 runloop 休眠，
// UI/逻辑都在引擎自己的线程上）。所以改为枚举任务内所有线程逐个扫：
//   task_threads → 每个非自身线程线程 suspend → 读 pc/sp/lr + 扫栈 → resume。
// 每个线程按 VA 集合哈希去重，只有栈内容变化才写一行：`<秒> t<port> <va>...`。
// 日志上限 24MB，防止打爆存储。
static void *NBAGCSampleThread(void *arg) {
    (void)arg;
    mach_port_t selfPort = mach_thread_self();
    uintptr_t frames[64];
    uintptr_t codeLo = 0x100000000 + gNBAGCImageBase + kNBAGCCodeLoOff;
    uintptr_t codeHi = codeLo + kNBAGCCodeSize;

    enum { MAX_TRACK = 96 };
    mach_port_t seenPort[MAX_TRACK];
    uint64_t seenHash[MAX_TRACK];
    int seenCount = 0;

    long logBytes = 0;
    {
        FILE *pf = fopen(gNBAGCStackPath, "a");
        if (pf) { fseek(pf, 0, SEEK_END); logBytes = ftell(pf); fclose(pf); }
    }
    int stopped = 0;
    time_t lastStatSec = 0;

    while (gNBAGCSampling && !stopped) {
        int burst = gNBAGCBurst;
        if (burst > 0) {
            gNBAGCBurst = burst - 1;
            usleep(1000);   // v13: 触摸后 600ms 内 1ms 一轮
        } else {
            usleep(10000);  // 平时 10ms 一轮
        }
        if (!gNBAGCStackPath[0]) break;

        thread_act_array_t threads = NULL;
        mach_msg_type_number_t nth = 0;
        if (task_threads(mach_task_self(), &threads, &nth) != KERN_SUCCESS) continue;
        gNBAGCStatRounds++;

        for (mach_msg_type_number_t ti = 0; ti < nth && !stopped; ti++) {
            mach_port_t th = threads[ti];
            if (th == selfPort) continue;
            if (thread_suspend(th) != KERN_SUCCESS) continue;

            int n = 0;
            uintptr_t regs[5] = {0, 0, 0, 0, 0};   // v13: pc, x0, x1, x2, x3
            nb_arm_thread_state64_t state;
            mach_msg_type_number_t count = NB_ARM_THREAD_STATE64_COUNT;
            if (thread_get_state(th, NB_ARM_THREAD_STATE64,
                                 (thread_state_t)&state, &count) == KERN_SUCCESS) {
                n = NBAGCScanThreadStack((uintptr_t)state.__pc, (uintptr_t)state.__sp,
                                         (uintptr_t)state.__lr, codeLo, codeHi,
                                         frames, 64);
                regs[0] = (uintptr_t)state.__pc;
                regs[1] = (uintptr_t)state.__x[0];
                regs[2] = (uintptr_t)state.__x[1];
                regs[3] = (uintptr_t)state.__x[2];
                regs[4] = (uintptr_t)state.__x[3];
            }
            thread_resume(th);
            if (n <= 0) continue;

            uint64_t h = 1469598103934665603ULL;
            for (int i = 0; i < n; i++) { h ^= frames[i]; h *= 1099511628211ULL; }
            int idx = -1;
            for (int s = 0; s < seenCount; s++) {
                if (seenPort[s] == th) { idx = s; break; }
            }
            if (idx < 0) {
                if (seenCount >= MAX_TRACK) continue;
                idx = seenCount++;
                seenPort[idx] = th;
            }
            if (seenHash[idx] == h) continue;   // 栈没变，不重复记
            seenHash[idx] = h;

            FILE *sf = fopen(gNBAGCStackPath, "a");
            if (sf) {
                fprintf(sf, "%ld t%x", (long)time(NULL), (unsigned)th);
                for (int i = 0; i < n; i++) fprintf(sf, " %016lx", (unsigned long)frames[i]);
                fputc('\n', sf);
                // v13: 同一采样点的寄存器快照（pc 原始地址 + x0..x3），与上面的栈行同一秒/线程
                fprintf(sf, "R%ld t%x pc=%016lx x0=%016lx x1=%016lx x2=%016lx x3=%016lx\n",
                        (long)time(NULL), (unsigned)th,
                        (unsigned long)regs[0], (unsigned long)regs[1],
                        (unsigned long)regs[2], (unsigned long)regs[3],
                        (unsigned long)regs[4]);
                fclose(sf);
                gNBAGCStatWrites++;
                logBytes += 40 + n * 17 + 110;
                if (logBytes > 24 * 1024 * 1024) stopped = 1;
            }
        }
        // 释放 task_threads 返回的端口权限与数组（否则端口表会泄爆）
        for (mach_msg_type_number_t ti = 0; ti < nth; ti++) {
            mach_port_deallocate(mach_task_self(), threads[ti]);
        }
        if (threads && nth) {
            vm_deallocate(mach_task_self(), (vm_address_t)threads,
                          nth * sizeof(thread_act_t));
        }

        // 健康计数：每 5 秒写一行到 trace。如果 readfail 一直涨、writes 不涨，
        // 说明采样器没在工作 —— 不再出现"跑完却不知道为什么"的情况。
        time_t now = time(NULL);
        if (now != lastStatSec) {
            lastStatSec = now;
            if ((now % 5) == 0) {
                NBAGCLog(@"%s v13 sampler stats: rounds=%d writes=%d readfail=%d burst_left=%d",
                         kNBAGCTag, gNBAGCStatRounds, gNBAGCStatWrites,
                         gNBAGCStatReadFail, gNBAGCBurst);
            }
        }
    }
    if (stopped) NBAGCLog(@"%s v13 sampler: stack log hit 24MB cap, stopped", kNBAGCTag);
    return NULL;
}

#pragma mark - v14：弹窗文案内存扫描（只读，不改任何内存）

typedef struct {
    const char *tag;
    const uint8_t *pat;
    int len;
} nb_pat_t;

typedef struct {
    int tag;
    uintptr_t addr;
    uintptr_t rbase;
    uintptr_t rsize;
} nb_strhit_t;

// 「请登录」UTF-8 / UTF-16LE；「以继续」UTF-8 / UTF-16LE；英文兜底
static const uint8_t kNBPatZh8Login[]  = {0xe8,0xaf,0xb7,0xe7,0x99,0xbb,0xe5,0xbd,0x95};
static const uint8_t kNBPatZh8Jixu[]   = {0xe4,0xbb,0xa5,0xe7,0xbb,0xa7,0xe7,0xbb,0xad};
static const uint8_t kNBPatZh16Login[] = {0xf7,0x8b,0x7b,0x76,0x55,0x5f};
static const uint8_t kNBPatZh16Jixu[]  = {0xe5,0x4e,0xe7,0x7e,0xed,0x7e};
// v19：新弹窗「数据共享」「在线功能需要」的 UTF-16LE，放最前面，避免被 48 条上限挡住
static const uint8_t kNBPatZh16Share[]  = {0x70,0x65,0x6e,0x63,0x71,0x51,0xab,0x4e};
static const uint8_t kNBPatZh16Online[] = {0x28,0x57,0xbf,0x7e,0x9f,0x52,0xfd,0x80,0x00,0x97,0x81,0x89};
// v21：新文案「请等待设备验证」「正在连接」UTF-16LE
static const uint8_t kNBPatZh16WaitVerif[] = {0xf7,0x8b,0x49,0x7b,0x85,0x5f,0xbe,0x8b,0x07,0x59,0x8c,0x9a,0xc1,0x8b};
static const uint8_t kNBPatZh16Connecting[] = {0x63,0x6b,0x28,0x57,0xde,0x8f,0xa5,0x63};

static const nb_pat_t kNBScanPats[] = {
    {"zh16-share",  kNBPatZh16Share,  8},
    {"zh16-online", kNBPatZh16Online, 12},
    {"zh8-login",  kNBPatZh8Login,  9},
    {"zh8-jixu",   kNBPatZh8Jixu,   9},
    {"zh16-login", kNBPatZh16Login, 6},
    {"zh16-jixu",  kNBPatZh16Jixu,  6},
    {"en-please",  (const uint8_t *)"Please sign in to Game Center", 29},
    {"en-signin",  (const uint8_t *)"sign in to Game Center", 22},
    {"zh16-waitverif", kNBPatZh16WaitVerif, 14},
    {"zh16-connecting", kNBPatZh16Connecting, 8},
};
#define NB_SCAN_NPAT ((int)(sizeof(kNBScanPats) / sizeof(kNBScanPats[0])))
#define NB_SCAN_MAXHITS 96
#define NB_SCAN_MAXPTR 48

static int nb_scan_match(const uint8_t *buf, size_t n, uintptr_t base,
                         nb_strhit_t *hits, int *nhits, uintptr_t rbase, uintptr_t rsize) {
    for (int pi = 0; pi < NB_SCAN_NPAT && *nhits < NB_SCAN_MAXHITS; pi++) {
        const uint8_t *pat = kNBScanPats[pi].pat;
        int pl = kNBScanPats[pi].len;
        if ((size_t)pl > n) continue;
        size_t limit = n - (size_t)pl;
        size_t i = 0;
        while (i <= limit && *nhits < NB_SCAN_MAXHITS) {
            const uint8_t *p = memchr(buf + i, pat[0], limit - i + 1);
            if (!p) break;
            size_t off = (size_t)(p - buf);
            if (memcmp(p, pat, (size_t)pl) == 0) {
                uintptr_t a = base + off;
                int dup = 0;
                for (int h = 0; h < *nhits; h++) {
                    if (hits[h].addr == a) { dup = 1; break; }
                }
                if (!dup) {
                    hits[*nhits].tag = pi;
                    hits[*nhits].addr = a;
                    hits[*nhits].rbase = rbase;
                    hits[*nhits].rsize = rsize;
                    (*nhits)++;
                }
            }
            i = off + 1;
        }
    }
    return *nhits;
}

static void nb_log_ctx(int idx, uintptr_t addr, int back, int len) {
    if (addr < (uintptr_t)back) return;
    uintptr_t lo = addr - (uintptr_t)back;
    uint8_t tmp[192];
    if (len > (int)sizeof(tmp)) len = (int)sizeof(tmp);
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)lo, (vm_size_t)len,
                          (vm_address_t)tmp, &got) != KERN_SUCCESS || got == 0) return;
    char hex[420];
    int pos = 0;
    for (vm_size_t i = 0; i < got && pos < (int)sizeof(hex) - 3; i++) {
        pos += snprintf(hex + pos, sizeof(hex) - (size_t)pos, "%02x", tmp[i]);
    }
    hex[pos] = 0;
    NBAGCLog(@"v14 CTX#%d @%#lx hex=%s", idx, (unsigned long)lo, hex);
}

static void nb_dump_window(const char *tag, int idx, uintptr_t site, int before, int after) {
    int nw = before + 1 + after;
    if (nw > 32) nw = 32;
    if (site < (uintptr_t)(before * 8)) return;
    uintptr_t lo = site - (uintptr_t)(before * 8);
    uint64_t w[32];
    memset(w, 0, sizeof(w));
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)lo, (vm_size_t)(nw * 8),
                          (vm_address_t)w, &got) != KERN_SUCCESS || got == 0) return;
    int cnt = (int)(got / 8);
    char line[600];
    int pos = 0;
    for (int i = 0; i < cnt && pos < 500; i++) {
        pos += snprintf(line + pos, sizeof(line) - (size_t)pos, "%016llx ",
                        (unsigned long long)w[i]);
    }
    line[pos] = 0;
    NBAGCLog(@"v14 %s#%d site=%#lx base=%#lx nw=%d words=%s", tag, idx,
             (unsigned long)site, (unsigned long)lo, cnt, line);
    char anno[420];
    int ap = 0;
    uint64_t slide = (uint64_t)gNBAGCImageBase;
    for (int i = 0; i < cnt && ap < 340; i++) {
        uint64_t v = w[i];
        if (v >= 0x100000000ULL + slide && v < 0x10f47c000ULL + slide) {
            ap += snprintf(anno + ap, sizeof(anno) - (size_t)ap, "[%d]=%#llx ",
                           i, (unsigned long long)(v - slide));
        }
    }
    if (ap > 0) NBAGCLog(@"v14 %s#%d anno %s", tag, idx, anno);
}

// ---------- v15：弹窗对象回溯（堆内字符串 → 反向指针 → 含它的 ObjC 对象/类名 → 二级引用） ----------

#define NB_V15_MAXCLS  131072
#define NB_V15_MAXREF  96
#define NB_V15_MAXOBJ  24

static uintptr_t *gNBV15Cls = NULL;
static int gNBV15ClsN = 0;

static int nb_v15_cmpptr(const void *a, const void *b) {
    uintptr_t x = *(const uintptr_t *)a, y = *(const uintptr_t *)b;
    return (x < y) ? -1 : (x > y ? 1 : 0);
}

static void nb_v15_build_cls(void) {
    if (gNBV15Cls) return;
    int n = objc_getClassList(NULL, 0);
    if (n <= 0) { NBAGCLog(@"v15 clsset empty n=%d", n); return; }
    if (n > NB_V15_MAXCLS) n = NB_V15_MAXCLS;
    Class *buf = (Class *)malloc(sizeof(Class) * (size_t)n);
    if (!buf) return;
    int m = objc_getClassList(buf, n);
    if (m <= 0) { free(buf); return; }
    gNBV15Cls = (uintptr_t *)malloc(sizeof(uintptr_t) * (size_t)m);
    if (!gNBV15Cls) { free(buf); return; }
    for (int i = 0; i < m; i++) gNBV15Cls[i] = (uintptr_t)buf[i];
    qsort(gNBV15Cls, (size_t)m, sizeof(uintptr_t), nb_v15_cmpptr);
    gNBV15ClsN = m;
    free(buf);
    NBAGCLog(@"v15 clsset built n=%d", m);
}

static int nb_v15_is_cls(uintptr_t v) {
    if (!gNBV15Cls || v < 0x100000000ULL) return 0;
    return bsearch(&v, gNBV15Cls, (size_t)gNBV15ClsN, sizeof(uintptr_t), nb_v15_cmpptr) != NULL;
}

static void nb_v15_hex(const char *what, int idx, int a, uintptr_t addr, int len) {
    uint8_t tmp[32];
    int done = 0;
    while (done < len) {
        int n = len - done;
        if (n > (int)sizeof(tmp)) n = (int)sizeof(tmp);
        vm_size_t got = 0;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)(addr + (uintptr_t)done),
                              (vm_size_t)n, (vm_address_t)tmp, &got) != KERN_SUCCESS || got == 0) break;
        char hex[80];
        int p = 0;
        for (vm_size_t i = 0; i < got && p < 70; i++) {
            p += snprintf(hex + p, sizeof(hex) - (size_t)p, "%02x", tmp[i]);
        }
        hex[p] = 0;
        NBAGCLog(@"v15 %s#%d @%#lx hex=%s", what, idx, (unsigned long)(addr + (uintptr_t)done), hex);
        done += (int)got;
    }
}

typedef struct { uintptr_t lo, hi; } nb_v15_rng_t;
typedef struct { uintptr_t site, val; } nb_v15_ref_t;

static int nb_v15_refscan(const nb_v15_rng_t *rg, int nrg, nb_v15_ref_t *out, int cap) {
    int nref = 0;
    enum { CH = 256 * 1024 };
    uint8_t *rd = (uint8_t *)malloc(CH);
    if (!rd) return 0;
    vm_address_t addr = 0;
    for (;;) {
        vm_size_t vsize = 0;
        struct vm_region_basic_info_64 info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &vsize,
                                        VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &cnt, &obj);
        if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
        if (kr != KERN_SUCCESS || vsize == 0) break;
        if ((info.protection & VM_PROT_WRITE) && (info.protection & VM_PROT_READ)) {
            uintptr_t a = (uintptr_t)addr;
            uintptr_t end = a + (uintptr_t)vsize;
            while (a < end && nref < cap) {
                size_t want = (size_t)(end - a);
                if (want > CH) want = CH;
                vm_size_t got = 0;
                if (vm_read_overwrite(mach_task_self(), (vm_address_t)a, want,
                                      (vm_address_t)rd, &got) != KERN_SUCCESS || got == 0) break;
                uintptr_t q = (a + 7) & ~(uintptr_t)7;
                for (; q + 8 <= a + got && nref < cap; q += 8) {
                    uint64_t v = 0;
                    memcpy(&v, rd + (q - a), 8);
                    if (v < 0x100000000ULL) continue;
                    for (int r = 0; r < nrg; r++) {
                        if ((uintptr_t)v >= rg[r].lo && (uintptr_t)v < rg[r].hi) {
                            int dup = 0;
                            for (int k = 0; k < nref; k++) if (out[k].site == q) { dup = 1; break; }
                            if (!dup) { out[nref].site = q; out[nref].val = (uintptr_t)v; nref++; }
                            break;
                        }
                    }
                }
                a += got;
            }
        }
        addr += vsize;
    }
    free(rd);
    return nref;
}

// 在 ref site 之前找最近的合法 isa（证明它落在一个 ObjC 对象里），记录类名并把对象基址加入 objs
static void nb_v15_isa_probe(const char *lvl, int idx, int rid, uintptr_t site, uintptr_t val,
                             uintptr_t *objs, int *nobjs, int maxobjs) {
    for (int back = 8; back <= 0x100; back += 8) {
        if (site < (uintptr_t)back) break;
        uintptr_t a = site - (uintptr_t)back;
        uint64_t w = 0;
        vm_size_t got = 0;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)a, 8,
                              (vm_address_t)&w, &got) != KERN_SUCCESS || got != 8) continue;
        if (!nb_v15_is_cls((uintptr_t)w)) continue;
        void *isap = (void *)(uintptr_t)w;
        const char *cn = class_getName((__bridge Class)isap);
        NBAGCLog(@"v15 ISA %s#%d.%d site=%#lx val=%#lx obj=%#lx isa=%#lx ofs=%d cls=%s",
                 lvl, idx, rid, (unsigned long)site, (unsigned long)val,
                 (unsigned long)a, (unsigned long)w, back, cn ? cn : "?");
        if (objs && nobjs && *nobjs < maxobjs) {
            int dup = 0;
            for (int k = 0; k < *nobjs; k++) if (objs[k] == a) { dup = 1; break; }
            if (!dup) objs[(*nobjs)++] = a;
        }
        break;
    }
}

static void nb_v15_objdump(const char *tag, int idx, uintptr_t obj, uintptr_t slide) {
    // 0x100 字节十六进制 + 主二进制指针标注
    NBAGCLog(@"v15 %s#%d obj=%#lx", tag, idx, (unsigned long)obj);
    nb_v15_hex(tag, idx, 0, obj, 0x100);
    uint64_t w[32];
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)obj, sizeof(w), (vm_address_t)w, &got) != KERN_SUCCESS || got == 0) return;
    int cnt = (int)(got / 8);
    char anno[420];
    int ap = 0;
    for (int i = 0; i < cnt && ap < 340; i++) {
        uint64_t v = w[i];
        if (v >= 0x100000000ULL + slide && v < 0x10f47c000ULL + slide) {
            ap += snprintf(anno + ap, sizeof(anno) - (size_t)ap, "[%d]=%#llx ", i, (unsigned long long)(v - slide));
        }
    }
    if (ap > 0) NBAGCLog(@"v15 %s#%d obj=%#lx anno %s", tag, idx, (unsigned long)obj, anno);
}

static void nb_v15_chain(int idx, nb_strhit_t *hits, int nhits) {
    nb_v15_build_cls();
    int heap_hits[NB_SCAN_MAXHITS];
    int nh = 0;
    for (int h = 0; h < nhits; h++) {
        // 大块（0A 本地化表 8MB 级）不算；堆/临时区才算「弹窗现场」
        if (hits[h].rsize <= 0x200000) heap_hits[nh++] = h;
    }
    NBAGCLog(@"v15 chain start hits=%d heap_hits=%d", nhits, nh);
    if (nh == 0) return;
    uint64_t slide = (uint64_t)gNBAGCImageBase;

    uintptr_t objs[NB_V15_MAXOBJ];
    int nobjs = 0;

    // 一次全内存扫描覆盖所有堆内命中的范围（各 ±(0x40..0x90)）
    nb_v15_rng_t rg[NB_SCAN_MAXHITS];
    int nrg = 0;
    for (int k = 0; k < nh; k++) {
        int h = heap_hits[k];
        uintptr_t sa = hits[h].addr;
        uintptr_t d0 = (sa > 0x80) ? ((sa - 0x80) & ~(uintptr_t)0xF) : sa;
        NBAGCLog(@"v15 DLGHIT#%d hit#%d addr=%#lx region=%#lx+%#lx",
                 idx, h, (unsigned long)sa, (unsigned long)hits[h].rbase, (unsigned long)hits[h].rsize);
        nb_v15_hex("DWIN", idx, h, d0, 0x180);
        rg[nrg].lo = sa - 0x40;
        rg[nrg].hi = sa + 0x90;
        nrg++;
    }
    nb_v15_ref_t refs[NB_V15_MAXREF];
    int nr = nb_v15_refscan(rg, nrg, refs, NB_V15_MAXREF);
    NBAGCLog(@"v15 HOP1 refs=%d", nr);
    for (int i = 0; i < nr; i++) {
        NBAGCLog(@"v15 REF1#%d.%d site=%#lx -> %#lx", idx, i,
                 (unsigned long)refs[i].site, (unsigned long)refs[i].val);
        nb_v15_isa_probe("REF1", idx, i, refs[i].site, refs[i].val, objs, &nobjs, NB_V15_MAXOBJ);
    }

    NBAGCLog(@"v15 hop1 objs=%d", nobjs);
    for (int o = 0; o < nobjs; o++) nb_v15_objdump("OBJ1", idx, objs[o], slide);

    // 二级：找指向这些对象（±8 对齐槽覆盖 0x120 字节）的引用
    if (nobjs > 0) {
        nb_v15_rng_t rg[NB_V15_MAXOBJ];
        for (int o = 0; o < nobjs; o++) { rg[o].lo = objs[o]; rg[o].hi = objs[o] + 0x120; }
        nb_v15_ref_t refs[NB_V15_MAXREF];
        int nr = nb_v15_refscan(rg, nobjs, refs, NB_V15_MAXREF);
        NBAGCLog(@"v15 HOP2 refs=%d", nr);
        uintptr_t objs2[NB_V15_MAXOBJ];
        int nobjs2 = 0;
        for (int i = 0; i < nr; i++) {
            NBAGCLog(@"v15 REF2#%d.%d site=%#lx -> %#lx", idx, i,
                     (unsigned long)refs[i].site, (unsigned long)refs[i].val);
            nb_v15_isa_probe("REF2", idx, i, refs[i].site, refs[i].val, objs2, &nobjs2, NB_V15_MAXOBJ);
        }
        for (int o = 0; o < nobjs2; o++) nb_v15_objdump("OBJ2", idx, objs2[o], slide);
        NBAGCLog(@"v15 hop2 objs=%d", nobjs2);
    }
}

#pragma mark - v16：证伪优先诊断（只读观测，不改任何返回值）

// 观测1：GC 状态字 0x10eb9b000+0x6c（bit0=AUTHENTICATED，bit1=GENERATE_SIGNATURE_SUCCESS）
static int nb_v16_rd(uint64_t addr, void *dst, size_t len) {
    if (!addr) return 0;
    vm_size_t got = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)addr,
                                         (vm_size_t)len, (vm_address_t)dst, &got);
    return (kr == KERN_SUCCESS && got == len) ? 1 : 0;
}

static void nb_v16_log_gcword(const char *where) {
    uintptr_t addr = (uintptr_t)0x10eb9b000ULL + gNBAGCImageBase + 0x6c;
    uint8_t v = 0;
    if (!nb_v16_rd((uint64_t)addr, &v, 1)) {
        NBAGCLog(@"v16 GCWORD [%s] addr=%#lx READFAIL", where, (unsigned long)addr);
        return;
    }
    NBAGCLog(@"v16 GCWORD [%s] addr=%#lx byte=%#x bit0=%d bit1=%d",
             where, (unsigned long)addr, v, v & 1, (v >> 1) & 1);
}

// v17：实测( v16 )该字全程 byte=0x1(bit0=1,bit1=0)，而 0x10293bd84 的 orr #3 补丁从未执行到。
// 这里直接写 __DATA,__bss 数据页（段 prot=3，可写；不是 __TEXT 代码页，不触发 CODESIGNING）
// 把 bit1(GENERATE_SIGNATURE_SUCCESS) 置 1，并打 before/after 读回做证伪。
static void nb_v17_force_sigbit(const char *where) {
    volatile uint8_t *p = (volatile uint8_t *)(uintptr_t)(0x10eb9b000ULL + gNBAGCImageBase + 0x6c);
    uint8_t before = *p;
    *p = (uint8_t)(before | 0x2);
    uint8_t after = *p;
    NBAGCLog(@"v17 FORCEBIT [%s] p=%p before=%#x after=%#x bit0=%d bit1=%d",
             where, (void *)(uintptr_t)p, before, after, after & 1, (after >> 1) & 1);
}

// v18：运行时回读 12 个静态 patch 站点的指令字，确认修正后的 w1 合成点补丁确实进了
// 重打包后的主二进制（只读代码页，不写 __TEXT）。
static void nb_v18_patch_check(void) {
    static const struct { uint64_t va; uint32_t want; } chk[] = {
        {0x10256e494ULL, 0x52800021u}, // IsSessionValidWithId      cset w1,ne -> mov w1,#1
        {0x10256e49cULL, 0x52800021u}, // IsSessionValidWithId      mov  w1,#0  -> mov w1,#1
        {0x10256e8b4ULL, 0x52800021u}, // HasVerifiedSessionWithId  cset -> mov w1,#1
        {0x10256e8bcULL, 0x52800021u}, // HasVerifiedSessionWithId  mov0 -> mov w1,#1
        // v22: IsAppAttestPassedWithId 两站不再强置（让游戏自己走真 App Attest 流程）
        {0x10256e38cULL, 0x52800021u}, // IsGameCenterAllowedAge    cset -> mov w1,#1
        {0x10256e394ULL, 0x52800021u}, // IsGameCenterAllowedAge    mov0 -> mov w1,#1
        {0x10256e9bcULL, 0x52800001u}, // GetIsSessionDisabled      cset -> mov w1,#0 (0x52800001)
        {0x1025836b8ULL, 0x52800021u}, // GCUTIL_IsPlayerPhotoDis   cset -> mov w1,#1
        {0x1025836c0ULL, 0x52800021u}, // GCUTIL_IsPlayerPhotoDis   mov0 -> mov w1,#1
        {0x10256e254ULL, 0x52800034u}, // IsGameCenterAuthenticated cset w20,ne -> mov w20,#1
    };
    int total = (int)(sizeof(chk) / sizeof(chk[0]));
    int ok = 0;
    for (int i = 0; i < total; i++) {
        uint32_t got = 0;
        uint64_t addr = chk[i].va + (uint64_t)gNBAGCImageBase;
        if (!nb_v16_rd(addr, &got, 4)) {
            NBAGCLog(@"v18 PATCHCHK[%d] va=%#llx base=%#lx addr=%#llx READFAIL", i,
                     (unsigned long long)chk[i].va, (unsigned long)gNBAGCImageBase, (unsigned long long)addr);
            continue;
        }
        if (got == chk[i].want) { ok++; }
        else NBAGCLog(@"v18 PATCHCHK[%d] va=%#llx got=%#x want=%#x MISS", i,
                      (unsigned long long)chk[i].va, got, chk[i].want);
    }
    NBAGCLog(@"v18 PATCHCHK %d/%d", ok, total);
}

// 观测2：扫所有可写区域找 SESSION_STATUS magic 0x504521a8（小端 a8 21 45 50）
// 命中 addr = 对象基址 + 0x88c；base = hit - 0x88c。dump +0x864/+0x878/+0x880/+0x88c/+0x870/+0x860
#define NB_V16_MAXCAND 24
static void nb_v16_cand_dump(int idx, int n, uintptr_t hit) {
    if (hit < 0x88c) return;
    uintptr_t base = hit - 0x88c;
    uint32_t f860 = 0, f864 = 0, f880 = 0, f88c = 0, f870 = 0;
    uint64_t f878 = 0, vt = 0;
    int ok1 = nb_v16_rd(base + 0x860, &f860, 4);
    int ok2 = nb_v16_rd(base + 0x864, &f864, 4);
    int ok3 = nb_v16_rd(base + 0x870, &f870, 4);
    int ok4 = nb_v16_rd(base + 0x878, &f878, 8);
    int ok5 = nb_v16_rd(base + 0x880, &f880, 4);
    int ok6 = nb_v16_rd(base + 0x88c, &f88c, 4);
    nb_v16_rd(base, &vt, 8);
    NBAGCLog(@"v16 CAND#%d.%d hit=%#lx base=%#lx align=%d ok=%d%d%d%d%d%d vt=%#llx f860=%u f864=%#x f870=%#x f878=%#llx f880=%#x f88c=%#x",
             idx, n, (unsigned long)hit, (unsigned long)base, (int)((hit & 7) == 4),
             ok1, ok2, ok3, ok4, ok5, ok6,
             (unsigned long long)vt, f860, f864, f870,
             (unsigned long long)f878, f880, f88c);
}

static void nb_v16_magic_scan(int idx) {
    enum { CH3 = 256 * 1024 };
    uint8_t *rd = (uint8_t *)malloc(CH3);
    if (!rd) { NBAGCLog(@"v16 MAGIC#%d malloc fail", idx); return; }
    int total = 0, aligned = 0, logged = 0;
    vm_address_t addr = 0;
    for (;;) {
        vm_size_t vsize = 0;
        struct vm_region_basic_info_64 info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &vsize,
                                        VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &cnt, &obj);
        if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
        if (kr != KERN_SUCCESS || vsize == 0) break;
        if ((info.protection & VM_PROT_WRITE) && (info.protection & VM_PROT_READ)) {
            uintptr_t a = (uintptr_t)addr, end = a + (uintptr_t)vsize;
            while (a < end) {
                size_t want = (size_t)(end - a);
                if (want > CH3) want = CH3;
                vm_size_t got = 0;
                if (vm_read_overwrite(mach_task_self(), (vm_address_t)a, want,
                                      (vm_address_t)rd, &got) != KERN_SUCCESS || got == 0) break;
                for (size_t i = 0; i + 4 <= (size_t)got; i++) {
                    if (rd[i] == 0xa8 && rd[i+1] == 0x21 && rd[i+2] == 0x45 && rd[i+3] == 0x50) {
                        total++;
                        uintptr_t hit = a + (uintptr_t)i;
                        if ((hit & 7) == 4) aligned++;
                        if (logged < NB_V16_MAXCAND) {
                            nb_v16_cand_dump(idx, logged, hit);
                            logged++;
                        }
                    }
                }
                a += got;
            }
        }
        addr += vsize;
    }
    free(rd);
    NBAGCLog(@"v16 MAGIC#%d total=%d aligned=%d logged=%d", idx, total, aligned, logged);
}

static void NBAGCMemScanRun(int idx) {
    time_t t0 = time(NULL);
    NBAGCLog(@"v14 MEMSCAN#%d start", idx);
    nb_v16_log_gcword("scan-start");
    nb_v17_force_sigbit("scan-start");
    nb_strhit_t *hits = (nb_strhit_t *)calloc(NB_SCAN_MAXHITS, sizeof(nb_strhit_t));
    if (!hits) { NBAGCLog(@"v14 MEMSCAN#%d alloc fail", idx); return; }
    int nhits = 0;
    enum { CH = 256 * 1024, MAXPAT = 40 };
    uint8_t *rd = (uint8_t *)malloc(CH);
    uint8_t *buf = (uint8_t *)malloc(CH + MAXPAT);
    if (!rd || !buf) {
        free(rd); free(buf); free(hits);
        NBAGCLog(@"v14 MEMSCAN#%d buf alloc fail", idx);
        return;
    }

    // Pass 1：扫所有可写可读区域的字符串命中
    int nreg = 0;
    size_t scanned = 0;
    vm_address_t addr = 0;
    for (;;) {
        vm_size_t vsize = 0;
        struct vm_region_basic_info_64 info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &vsize,
                                        VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &cnt, &obj);
        if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
        if (kr != KERN_SUCCESS || vsize == 0) break;
        if ((info.protection & VM_PROT_WRITE) && (info.protection & VM_PROT_READ)) {
            nreg++;
            uintptr_t a = (uintptr_t)addr;
            uintptr_t end = a + (uintptr_t)vsize;
            size_t tail = 0;
            while (a < end && nhits < NB_SCAN_MAXHITS) {
                size_t want = (size_t)(end - a);
                if (want > CH) want = CH;
                vm_size_t got = 0;
                kern_return_t r2 = vm_read_overwrite(mach_task_self(), (vm_address_t)a,
                                                     want, (vm_address_t)rd, &got);
                if (r2 != KERN_SUCCESS || got == 0) break;
                if (tail) memcpy(buf, buf + CH + MAXPAT - tail, tail); // 上块尾部（保存在 buf 尾）
                memcpy(buf + tail, rd, got);
                nb_scan_match(buf, tail + got, a - tail, hits, &nhits, (uintptr_t)addr, (uintptr_t)vsize);
                size_t tot = tail + got;
                size_t keep = (tot >= MAXPAT - 1) ? (size_t)(MAXPAT - 1) : tot;
                if (keep) memmove(buf + CH + MAXPAT - keep, buf + tot - keep, keep);
                tail = keep;
                scanned += got;
                a += got;
            }
        }
        addr += vsize;
    }
    NBAGCLog(@"v14 MEMSCAN#%d pass1 regions=%d scanned_MB=%.1f hits=%d", idx, nreg,
             scanned / 1048576.0, nhits);
    for (int h = 0; h < nhits; h++) {
        NBAGCLog(@"v14 STRHIT#%d.%d tag=%s addr=%#lx region=%#lx+%#lx", idx, h,
                 kNBScanPats[hits[h].tag].tag, (unsigned long)hits[h].addr,
                 (unsigned long)hits[h].rbase, (unsigned long)hits[h].rsize);
        nb_log_ctx(idx, hits[h].addr, 48, 144);
    }
    {
        int tagcnt[NB_SCAN_NPAT];
        memset(tagcnt, 0, sizeof(tagcnt));
        for (int h = 0; h < nhits; h++) tagcnt[hits[h].tag]++;
        NBAGCLog(@"v19 TEXTSUM#%d share=%d online=%d zh8login=%d zh8jixu=%d zh16login=%d zh16jixu=%d en=%d waitverif=%d connecting=%d",
                 idx, tagcnt[0], tagcnt[1], tagcnt[2], tagcnt[3], tagcnt[4], tagcnt[5],
                 tagcnt[6] + tagcnt[7], tagcnt[8], tagcnt[9]);
        int showed = 0;
        for (int h = 0; h < nhits && showed < 6; h++) {
            if (hits[h].tag != 4) continue;   // zh16-login（v19 起索引=4）
            uint16_t wb[80];
            if (!nb_v16_rd((uint64_t)hits[h].addr, wb, sizeof(wb))) continue;
            int n = 0;
            while (n < 80 && wb[n] != 0) n++;
            if (n <= 0 || n > 72) continue;
            NSString *s = [NSString stringWithCharacters:wb length:(NSUInteger)n];
            NBAGCLog(@"v16 TEXT#%d.%d @%#lx %@", idx, h, (unsigned long)hits[h].addr, s);
            showed++;
        }
        // v19：把「数据共享 / 在线功能需要」命中的整段 UTF-16 文本读出来（证伪：若日志有整句=文本在内存，地址即定位锚点）
        int showed2 = 0;
        for (int h = 0; h < nhits && showed2 < 14; h++) {
            int tg = hits[h].tag;
            if (!(tg == 0 || tg == 1 || tg == 8 || tg == 9)) continue;
            uint16_t wb[96];
            if (!nb_v16_rd((uint64_t)hits[h].addr, wb, sizeof(wb))) continue;
            int n = 0;
            while (n < 96 && wb[n] != 0) n++;
            if (n <= 0 || n > 88) continue;
            NSString *s = [NSString stringWithCharacters:wb length:(NSUInteger)n];
            NBAGCLog(@"v19 SHARETXT#%d.%d tag=%s @%#lx %@", idx, h,
                     kNBScanPats[hits[h].tag].tag, (unsigned long)hits[h].addr, s);
            showed2++;
        }
    }

    // v16：先做 magic 扫描（SESSION_STATUS，关键观测优先落盘），再做 v15 的回溯链
    // （v15 最后会话停在 DWIN#2 之后、HOP1 之前，chain 的 refscan 很重，放到最后避免拖死关键读数）
    // v17：magic 扫描已证伪（0x504521a8 命中 1 万+），关掉以减负；改为强制 bit1 + 继续 v15 链
    nb_v16_log_gcword("scan-mid");
    nb_v17_force_sigbit("scan-mid");
    if (0) nb_v16_magic_scan(idx);
    nb_v15_chain(idx, hits, nhits);
    nb_v16_log_gcword("scan-end");
    nb_v17_force_sigbit("scan-end");
    int nptr = 0;
    NBAGCLog(@"v14 MEMSCAN#%d done hits=%d ptrhits=%d elapsed=%lds",
             idx, nhits, nptr, (long)(time(NULL) - t0));
    free(rd); free(buf); free(hits);
}

static void *NBAGCMemScanThread(void *arg) {
    (void)arg;
    for (;;) {
        long at = gNBAGCScanAt;
        if (at > 0 && time(NULL) >= at && gNBAGCScansDone < 4 && !gNBAGCScanBusy) {
            gNBAGCScanAt = 0;
            gNBAGCScanBusy = 1;
            int idx = ++gNBAGCScansDone;
            NBAGCMemScanRun(idx);
            gNBAGCScanBusy = 0;
        }
        usleep(200000);
    }
    return NULL;
}

static void NBAGCInstallV10Sampler(void) {
    NBAGCStackInit();
    if (!gNBAGCStackPath[0]) {
        NBAGCLog(@"%s v13 sampler: no Documents path, skip", kNBAGCTag);
        return;
    }
    gNBAGCSampling = 1;
    gNBAGCStatRounds = 0;
    gNBAGCStatWrites = 0;
    gNBAGCStatReadFail = 0;
    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int rc = pthread_create(&th, &attr, NBAGCSampleThread, NULL);
    pthread_attr_destroy(&attr);
    NBAGCLog(@"%s v14 all-thread sampler STARTED rc=%d base=%#lx path=%s",
             kNBAGCTag, rc, (unsigned long)gNBAGCImageBase, gNBAGCStackPath);

    pthread_t mth;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int mrc = pthread_create(&mth, &attr, NBAGCMemScanThread, NULL);
    pthread_attr_destroy(&attr);
    NBAGCLog(@"%s v14 memscan thread STARTED rc=%d", kNBAGCTag, mrc);

    // v12：触摸锚点 —— swizzle -[UIApplication sendEvent:]，记录每次触摸时间并触发高速采样
    Class appCls = objc_getClass("UIApplication");
    if (appCls) {
        NBAGCSwizzleInstanceMethod(appCls, "sendEvent:", (IMP)nb_touch_sendEvent, &gOrig_sendEvent);
        NBAGCLog(@"%s v14 UIApplication sendEvent: swizzled orig=%p", kNBAGCTag, gOrig_sendEvent);
    } else {
        NBAGCLog(@"%s v14 UIApplication class not found", kNBAGCTag);
    }
}

#pragma mark - v23：运行时观测（纯读，不改行为）

// 目的：定位「客户端把固定 48B session/login 响应判成失败」的解析函数。
// arm64 Block 内存布局：isa(+0) flags(+8) reserved(+12) invoke(+16) descriptor(+24)。
// invoke 就是游戏传入的响应处理函数入口；VA = invoke - slide。
// 证伪指标：
//   CBINVOKE 计数为 0 → 请求没走 completionHandler 变体（game 用 delegate）。
//   inText=0        → invoke 不在主二进制 __text（在其它 dylib/系统库）。
static volatile int gNBAGCV23CBCount = 0;
static void nb_v23_log_block_invoke(const char *tag,
                                    void (^block)(NSData *, NSURLResponse *, NSError *)) {
    int n = __sync_add_and_fetch(&gNBAGCV23CBCount, 1);
    if (!block) { NBAGCLog(@"v23 CBINVOKE#%d %s block=nil", n, tag); return; }
    void *bp = (__bridge void *)block;
    void *isa = NULL, *invoke = NULL;
    uint32_t flags = 0;
    memcpy(&isa,    (uint8_t *)bp + 0,  sizeof(isa));
    memcpy(&flags,  (uint8_t *)bp + 8,  sizeof(flags));
    memcpy(&invoke, (uint8_t *)bp + 16, sizeof(invoke));
    uint64_t va = (uint64_t)(uintptr_t)invoke - (uint64_t)gNBAGCImageBase;
    int inText = (va >= (uint64_t)kNBAGCCodeLoOff &&
                  va <  (uint64_t)kNBAGCCodeLoOff + (uint64_t)kNBAGCCodeSize);
    NBAGCLog(@"v23 CBINVOKE#%d %s block=%p isa=%p flags=%#x invoke=%p va=%#llx inText=%d",
             n, tag, bp, isa, flags, invoke, (unsigned long long)va, inText);
}

// 响应到达瞬间抓当前线程 FP 链返回地址（只读栈内存）。
// 证伪指标：frames=0 → 游戏编译用了 omit-frame-pointer，此路不通。
static int nb_v23_walk_stack(uint64_t *out, int max) {
    int n = 0;
    uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
    uintptr_t lr = (uintptr_t)__builtin_return_address(0);
    uintptr_t slide = (uintptr_t)gNBAGCImageBase;
    uintptr_t lo = 0x100000000ULL + slide + kNBAGCCodeLoOff;
    uintptr_t hi = lo + kNBAGCCodeSize;
    if (lr >= lo && lr < hi && (lr & 3) == 0) {
        out[n++] = (uint64_t)(lr - slide);
        if (n >= max) return n;
    }
    for (int i = 0; i < 48 && fp > 0x100000 && n < max; i++) {
        uintptr_t nextfp = 0, ret = 0;
        vm_size_t sz = 0;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)fp, 8,
                              (vm_address_t)&nextfp, &sz) != KERN_SUCCESS || sz != 8) break;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)(fp + 8), 8,
                              (vm_address_t)&ret, &sz) != KERN_SUCCESS || sz != 8) break;
        if (nextfp <= fp) break;                 // FP 链单调递增
        if (ret >= lo && ret < hi && (ret & 3) == 0) {
            out[n++] = (uint64_t)(ret - slide);
            if (n >= max) break;
        }
        fp = nextfp;
    }
    return n;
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
        // v19：无 completionHandler 的 dataTaskWithRequest: 变体（delegate 方式），只记请求不包装回调
        SEL o2 = sel_registerName("dataTaskWithRequest:");
        SEL m2s = sel_registerName("nbagc_dt_request:");
        Method x1 = class_getInstanceMethod(c, o2);
        Method x2 = class_getInstanceMethod(c, m2s);
        if (x1 && x2) {
            method_exchangeImplementations(x1, x2);
            NBAGCLog(@"%s NSURLSession dataTaskWithRequest: swizzled", kNBAGCTag);
        }
    });
}

- (NSURLSessionDataTask *)nbagc_dt_request:(NSURLRequest *)request {
    NBAGCLog(@"REQ2 %@ %@ body(%lu)", request.HTTPMethod ?: @"GET", request.URL.absoluteString,
             (unsigned long)(request.HTTPBody ? request.HTTPBody.length : 0));
    return [self nbagc_dt_request:request];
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
    // v23：登录请求的 completion block invoke = 游戏响应解析函数入口（纯读）
    if ([url.absoluteString rangeOfString:@"2kgames.com"].location != NSNotFound) {
        nb_v23_log_block_invoke("login-req", completionHandler);
    }
    // v21：2K 请求体完整 hex（≤2048B），看 728B 里是否含 GC 签名/AppAttest 字段或明文 key
    NSData *fullBody = request.HTTPBody;
    if (fullBody.length > 0 && fullBody.length <= 2048 &&
        [url.absoluteString rangeOfString:@"2kgames.com"].location != NSNotFound) {
        const uint8_t *fb = (const uint8_t *)fullBody.bytes;
        NSMutableString *fh = [NSMutableString stringWithCapacity:fullBody.length * 2];
        for (NSUInteger i = 0; i < fullBody.length; i++) [fh appendFormat:@"%02x", fb[i]];
        NBAGCLog(@"v21 BODYFULL %@ len=%lu hex=%@", url.absoluteString, (unsigned long)fullBody.length, fh);
    }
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
        // v16: 非 login 请求也记录状态；小响应体打完整 hex（防"200 但 body 是降级/受限"）
        if (data.length > 0 && data.length <= 512) {
            const uint8_t *b = (const uint8_t *)data.bytes;
            NSMutableString *hx = [NSMutableString stringWithCapacity:data.length * 2];
            for (NSUInteger i = 0; i < data.length; i++) [hx appendFormat:@"%02x", b[i]];
            NBAGCLog(@"v16 RSPHEX %@ len=%lu hex=%@", url.absoluteString, (unsigned long)data.length, hx);
        }
        // v23：响应到达瞬间抓当前线程 FP 链，定位判失败的上游函数（纯读，不改调用）
        if ([url.absoluteString rangeOfString:@"2kgames.com"].location != NSNotFound) {
            uint64_t v23f[24];
            int nv = nb_v23_walk_stack(v23f, 24);
            NSMutableString *vs = [NSMutableString stringWithCapacity:(NSUInteger)nv * 12];
            for (int i = 0; i < nv; i++) {
                if (i) [vs appendString:@","];
                [vs appendFormat:@"%#llx", (unsigned long long)v23f[i]];
            }
            NBAGCLog(@"v23 RSPSTACK %@ frames=%d va=[%@]", url.absoluteString, nv, vs);
            // 证伪：把真正被调用的 block 的 invoke 再打一次，和 login-req 时对比是否同一函数
            nb_v23_log_block_invoke("login-rsp", completionHandler);
        }
        // v27: 撤回 v26 的 48B 响应体破坏（单变量 = 真 GC 身份），响应原样透传
        completionHandler(data, response, error);
    };
    return [self nbagc_dataTaskWithRequest:request completionHandler:wrapped];
}

@end

#pragma mark - v20：同意/设置写入观测（仅 ObjC swizzle；不再用 __interpose）

// v19 用 __DATA,__interpose 拦截 fopen/open/CFPreferencesSetAppValue/SetValue，
// 但在 iOS 27.2.1 的 dyld4 上 dlsym(RTLD_NEXT,"open") 返回的仍是本 dylib 的 replacement，
// nb19_open 调 gNBAGCRawOpen 时无限自递归 → 主线程在 dyld 初始化期栈溢出闪退
// （崩溃报告：nb19_open 帧重复 8 层 + Stack Guard SIGSEGV）。
// v20 删除全部 __interpose 与 dlsym(RTLD_NEXT)；只保留已验证安全的
// method_exchangeImplementations，观测 NSUserDefaults / NSFileManager / NSData / NSString /
// NSArray / NSDictionary 的写入调用。
// 证伪：点击按钮后若仍无 v20 行 → 写入不走 ObjC 层（可能是 C 层 fstream/fopen/CFPreferences 直调）。

static volatile int gNBAGCWriteHooksReady = 0;
static volatile int gNBAGCInWriteHook = 0;
static int gNBAGCV20Swizzled = 0;

static NSString *nb20_short_str(NSString *s) {
    if (!s) return @"(nil)";
    if (s.length <= 140) return s;
    return [[s substringToIndex:140] stringByAppendingString:@"..."];
}

static NSString *nb20_short_obj(id v) {
    if (!v) return @"(nil)";
    NSString *s = nil;
    @try {
        if ([v isKindOfClass:[NSData class]]) {
            s = [NSString stringWithFormat:@"NSData(%lu)", (unsigned long)[(NSData *)v length]];
        } else if ([v isKindOfClass:[NSString class]]) {
            s = (NSString *)v;
        } else {
            s = [v description];
        }
    } @catch (id e) { s = @"(desc-err)"; }
    return nb20_short_str(s);
}

static void nb20_write_log(NSString *msg) {
    if (!gNBAGCWriteHooksReady || gNBAGCInWriteHook) return;
    gNBAGCInWriteHook = 1;
    NBAGCLog(@"v20 %@", msg);
    gNBAGCInWriteHook = 0;
}

static void nb20_swz(const char *clsName, const char *origSel, const char *mySel) {
    Class c = objc_getClass(clsName);
    SEL so = sel_registerName(origSel);
    SEL sm = sel_registerName(mySel);
    Method m1 = c ? class_getInstanceMethod(c, so) : NULL;
    Method m2 = c ? class_getInstanceMethod(c, sm) : NULL;
    if (m1 && m2) {
        method_exchangeImplementations(m1, m2);
        gNBAGCV20Swizzled++;
    } else {
        NBAGCLog(@"v20 swz skip %s %s (c=%p m1=%p m2=%p)", clsName, origSel, c, m1, m2);
    }
}

static void NBAGCInstallV20WriteHooks(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        int before = gNBAGCV20Swizzled;
        // NSUserDefaults：key/value 写入
        nb20_swz("NSUserDefaults", "setObject:forKey:", "nbagc20_setObject:forKey:");
        nb20_swz("NSUserDefaults", "removeObjectForKey:", "nbagc20_removeObjectForKey:");
        nb20_swz("NSUserDefaults", "setBool:forKey:", "nbagc20_setBool:forKey:");
        nb20_swz("NSUserDefaults", "setInteger:forKey:", "nbagc20_setInteger:forKey:");
        nb20_swz("NSUserDefaults", "setFloat:forKey:", "nbagc20_setFloat:forKey:");
        nb20_swz("NSUserDefaults", "setDouble:forKey:", "nbagc20_setDouble:forKey:");
        // NSFileManager：建文件/建目录/删除/移动/拷贝
        nb20_swz("NSFileManager", "createFileAtPath:contents:attributes:", "nbagc20_createFileAtPath:contents:attributes:");
        nb20_swz("NSFileManager", "createDirectoryAtPath:withIntermediateDirectories:attributes:error:", "nbagc20_createDirectoryAtPath:withIntermediateDirectories:attributes:error:");
        nb20_swz("NSFileManager", "removeItemAtPath:error:", "nbagc20_removeItemAtPath:error:");
        nb20_swz("NSFileManager", "moveItemAtPath:toPath:error:", "nbagc20_moveItemAtPath:toPath:error:");
        nb20_swz("NSFileManager", "copyItemAtPath:toPath:error:", "nbagc20_copyItemAtPath:toPath:error:");
        // NSData / NSString / NSArray / NSDictionary：写文件
        nb20_swz("NSData", "writeToFile:options:error:", "nbagc20_data_writeToFile:options:error:");
        nb20_swz("NSData", "writeToFile:atomically:", "nbagc20_data_writeToFile:atomically:");
        nb20_swz("NSData", "writeToURL:options:error:", "nbagc20_data_writeToURL:options:error:");
        nb20_swz("NSString", "writeToFile:atomically:encoding:error:", "nbagc20_str_writeToFile:atomically:encoding:error:");
        nb20_swz("NSString", "writeToFile:atomically:", "nbagc20_str_writeToFile:atomically:");
        nb20_swz("NSArray", "writeToFile:atomically:", "nbagc20_arr_writeToFile:atomically:");
        nb20_swz("NSDictionary", "writeToFile:atomically:", "nbagc20_dict_writeToFile:atomically:");
        NBAGCLog(@"v20 write hooks installed: swizzled=%d total=%d", gNBAGCV20Swizzled - before, gNBAGCV20Swizzled);
    });
}

@interface NSUserDefaults (NBAGCWriteTrace20)
- (void)nbagc20_setObject:(id)value forKey:(NSString *)defaultName;
- (void)nbagc20_removeObjectForKey:(NSString *)defaultName;
- (void)nbagc20_setBool:(BOOL)value forKey:(NSString *)defaultName;
- (void)nbagc20_setInteger:(NSInteger)value forKey:(NSString *)defaultName;
- (void)nbagc20_setFloat:(float)value forKey:(NSString *)defaultName;
- (void)nbagc20_setDouble:(double)value forKey:(NSString *)defaultName;
@end
@implementation NSUserDefaults (NBAGCWriteTrace20)
- (void)nbagc20_setObject:(id)value forKey:(NSString *)defaultName {
    nb20_write_log([NSString stringWithFormat:@"UD setObject key=%@ val=%@", defaultName, nb20_short_obj(value)]);
    [self nbagc20_setObject:value forKey:defaultName];
}
- (void)nbagc20_removeObjectForKey:(NSString *)defaultName {
    nb20_write_log([NSString stringWithFormat:@"UD removeObject key=%@", defaultName]);
    [self nbagc20_removeObjectForKey:defaultName];
}
- (void)nbagc20_setBool:(BOOL)value forKey:(NSString *)defaultName {
    nb20_write_log([NSString stringWithFormat:@"UD setBool key=%@ val=%d", defaultName, (int)value]);
    [self nbagc20_setBool:value forKey:defaultName];
}
- (void)nbagc20_setInteger:(NSInteger)value forKey:(NSString *)defaultName {
    nb20_write_log([NSString stringWithFormat:@"UD setInteger key=%@ val=%ld", defaultName, (long)value]);
    [self nbagc20_setInteger:value forKey:defaultName];
}
- (void)nbagc20_setFloat:(float)value forKey:(NSString *)defaultName {
    nb20_write_log([NSString stringWithFormat:@"UD setFloat key=%@ val=%g", defaultName, (double)value]);
    [self nbagc20_setFloat:value forKey:defaultName];
}
- (void)nbagc20_setDouble:(double)value forKey:(NSString *)defaultName {
    nb20_write_log([NSString stringWithFormat:@"UD setDouble key=%@ val=%g", defaultName, value]);
    [self nbagc20_setDouble:value forKey:defaultName];
}
@end

@interface NSFileManager (NBAGCWriteTrace20)
- (BOOL)nbagc20_createFileAtPath:(NSString *)path contents:(NSData *)contents attributes:(NSDictionary *)attributes;
- (BOOL)nbagc20_createDirectoryAtPath:(NSString *)path withIntermediateDirectories:(BOOL)createIntermediates attributes:(NSDictionary *)attributes error:(NSError **)error;
- (BOOL)nbagc20_removeItemAtPath:(NSString *)path error:(NSError **)error;
- (BOOL)nbagc20_moveItemAtPath:(NSString *)srcPath toPath:(NSString *)dstPath error:(NSError **)error;
- (BOOL)nbagc20_copyItemAtPath:(NSString *)srcPath toPath:(NSString *)dstPath error:(NSError **)error;
@end
@implementation NSFileManager (NBAGCWriteTrace20)
- (BOOL)nbagc20_createFileAtPath:(NSString *)path contents:(NSData *)contents attributes:(NSDictionary *)attributes {
    nb20_write_log([NSString stringWithFormat:@"FM createFile %@ len=%lu", path, (unsigned long)contents.length]);
    return [self nbagc20_createFileAtPath:path contents:contents attributes:attributes];
}
- (BOOL)nbagc20_createDirectoryAtPath:(NSString *)path withIntermediateDirectories:(BOOL)createIntermediates attributes:(NSDictionary *)attributes error:(NSError **)error {
    nb20_write_log([NSString stringWithFormat:@"FM mkdir %@", path]);
    return [self nbagc20_createDirectoryAtPath:path withIntermediateDirectories:createIntermediates attributes:attributes error:error];
}
- (BOOL)nbagc20_removeItemAtPath:(NSString *)path error:(NSError **)error {
    nb20_write_log([NSString stringWithFormat:@"FM remove %@", path]);
    return [self nbagc20_removeItemAtPath:path error:error];
}
- (BOOL)nbagc20_moveItemAtPath:(NSString *)srcPath toPath:(NSString *)dstPath error:(NSError **)error {
    nb20_write_log([NSString stringWithFormat:@"FM move %@ -> %@", srcPath, dstPath]);
    return [self nbagc20_moveItemAtPath:srcPath toPath:dstPath error:error];
}
- (BOOL)nbagc20_copyItemAtPath:(NSString *)srcPath toPath:(NSString *)dstPath error:(NSError **)error {
    nb20_write_log([NSString stringWithFormat:@"FM copy %@ -> %@", srcPath, dstPath]);
    return [self nbagc20_copyItemAtPath:srcPath toPath:dstPath error:error];
}
@end

@interface NSData (NBAGCWriteTrace20)
- (BOOL)nbagc20_data_writeToFile:(NSString *)path options:(NSDataWritingOptions)mask error:(NSError **)errorPtr;
- (BOOL)nbagc20_data_writeToFile:(NSString *)path atomically:(BOOL)useAuxiliaryFile;
- (BOOL)nbagc20_data_writeToURL:(NSURL *)url options:(NSDataWritingOptions)mask error:(NSError **)errorPtr;
@end
@implementation NSData (NBAGCWriteTrace20)
- (BOOL)nbagc20_data_writeToFile:(NSString *)path options:(NSDataWritingOptions)mask error:(NSError **)errorPtr {
    nb20_write_log([NSString stringWithFormat:@"DATA write %@ opt=%#lx len=%lu", path, (unsigned long)mask, (unsigned long)self.length]);
    return [self nbagc20_data_writeToFile:path options:mask error:errorPtr];
}
- (BOOL)nbagc20_data_writeToFile:(NSString *)path atomically:(BOOL)useAuxiliaryFile {
    nb20_write_log([NSString stringWithFormat:@"DATA writeA %@ atomically=%d len=%lu", path, (int)useAuxiliaryFile, (unsigned long)self.length]);
    return [self nbagc20_data_writeToFile:path atomically:useAuxiliaryFile];
}
- (BOOL)nbagc20_data_writeToURL:(NSURL *)url options:(NSDataWritingOptions)mask error:(NSError **)errorPtr {
    nb20_write_log([NSString stringWithFormat:@"DATA writeURL %@ opt=%#lx len=%lu", url, (unsigned long)mask, (unsigned long)self.length]);
    return [self nbagc20_data_writeToURL:url options:mask error:errorPtr];
}
@end

@interface NSString (NBAGCWriteTrace20)
- (BOOL)nbagc20_str_writeToFile:(NSString *)path atomically:(BOOL)useAuxiliaryFile encoding:(NSStringEncoding)enc error:(NSError **)error;
- (BOOL)nbagc20_str_writeToFile:(NSString *)path atomically:(BOOL)useAuxiliaryFile;
@end
@implementation NSString (NBAGCWriteTrace20)
- (BOOL)nbagc20_str_writeToFile:(NSString *)path atomically:(BOOL)useAuxiliaryFile encoding:(NSStringEncoding)enc error:(NSError **)error {
    nb20_write_log([NSString stringWithFormat:@"STR write %@ enc=%lu len=%lu", path, (unsigned long)enc, (unsigned long)self.length]);
    return [self nbagc20_str_writeToFile:path atomically:useAuxiliaryFile encoding:enc error:error];
}
- (BOOL)nbagc20_str_writeToFile:(NSString *)path atomically:(BOOL)useAuxiliaryFile {
    nb20_write_log([NSString stringWithFormat:@"STR writeA %@ len=%lu", path, (unsigned long)self.length]);
    return [self nbagc20_str_writeToFile:path atomically:useAuxiliaryFile];
}
@end

@interface NSArray (NBAGCWriteTrace20)
- (BOOL)nbagc20_arr_writeToFile:(NSString *)path atomically:(BOOL)useAuxiliaryFile;
@end
@implementation NSArray (NBAGCWriteTrace20)
- (BOOL)nbagc20_arr_writeToFile:(NSString *)path atomically:(BOOL)useAuxiliaryFile {
    nb20_write_log([NSString stringWithFormat:@"ARR write %@ count=%lu", path, (unsigned long)self.count]);
    return [self nbagc20_arr_writeToFile:path atomically:useAuxiliaryFile];
}
@end

@interface NSDictionary (NBAGCWriteTrace20)
- (BOOL)nbagc20_dict_writeToFile:(NSString *)path atomically:(BOOL)useAuxiliaryFile;
@end
@implementation NSDictionary (NBAGCWriteTrace20)
- (BOOL)nbagc20_dict_writeToFile:(NSString *)path atomically:(BOOL)useAuxiliaryFile {
    nb20_write_log([NSString stringWithFormat:@"DICT write %@ count=%lu", path, (unsigned long)self.count]);
    return [self nbagc20_dict_writeToFile:path atomically:useAuxiliaryFile];
}
@end

#pragma mark - v24：NSUserDefaults 读取门观测（纯读，不改行为）

// v20 只 hook 了写（setInteger:forKey: 等），没 hook 读。日志里 DATA_SHARING 被反复写 1/0，
// 但 AGREEMENT_CHECKED 从未被写 —— 无法知道点击时游戏读哪个门、读到什么值。
// v24 swizzle 三个读方法，先调原实现拿真实返回值，打日志后原样返回。
// 证伪指标：GETSUM total 点击后必须增长（读路径必过 NSUserDefaults）；focus=关注 key 命中数。

static volatile int gNBAGCV24ReadHooksReady = 0;
static volatile int gNBAGCV24InReadHook = 0;
static volatile int gNBAGCV24GetTotal = 0;
static volatile int gNBAGCV24GetFocus = 0;

static BOOL nb24_is_focus_key(NSString *k) {
    if (!k) return NO;
    static NSString *kw[] = {
        @"DATA_SHARING", @"AGREEMENT_CHECKED", @"SHARE", @"AGREE",
        @"LOGIN", @"SESSION", @"ONLINE", @"CONSENT", @"VERIF",
        @"ATTEST", @"DISABLED", @"STATUS", @"DEVICE", @"SIGNIN"
    };
    for (int i = 0; i < 14; i++) {
        if ([k rangeOfString:kw[i] options:NSCaseInsensitiveSearch].location != NSNotFound) return YES;
    }
    return NO;
}

static void nb24_log_get(NSString *sel, NSString *key, id val, BOOL isInt, long long iv) {
    int total = __sync_add_and_fetch(&gNBAGCV24GetTotal, 1);
    if (!gNBAGCV24ReadHooksReady || gNBAGCV24InReadHook) return;
    gNBAGCV24InReadHook = 1;
    // 证伪指标：无论是否关注 key，每 200 次读取打一次 GETSUM 快照。
    // total 点击后必须增长 → 证明读路径确实经过 NSUserDefaults（hook 生效）。
    if (total <= 3 || total % 200 == 0) {
        NBAGCLog(@"v24 GETSUM total=%d focus=%d last=%@", total, gNBAGCV24GetFocus, key);
    }
    if (nb24_is_focus_key(key)) {
        int focus = __sync_add_and_fetch(&gNBAGCV24GetFocus, 1);
        NSString *v = isInt ? [NSString stringWithFormat:@"%lld", iv] : nb20_short_obj(val);
        if (focus <= 400) {
            NBAGCLog(@"v24 GET#%d/%d %@ key=%@ val=%@", total, focus, sel, key, v);
        }
    }
    gNBAGCV24InReadHook = 0;
}

@interface NSUserDefaults (NBAGCReadTrace24)
- (NSInteger)nbagc24_integerForKey:(NSString *)defaultName;
- (BOOL)nbagc24_boolForKey:(NSString *)defaultName;
- (id)nbagc24_objectForKey:(NSString *)defaultName;
@end
@implementation NSUserDefaults (NBAGCReadTrace24)
- (NSInteger)nbagc24_integerForKey:(NSString *)defaultName {
    NSInteger v = [self nbagc24_integerForKey:defaultName];
    nb24_log_get(@"integerForKey", defaultName, nil, YES, (long long)v);
    return v;
}
- (BOOL)nbagc24_boolForKey:(NSString *)defaultName {
    BOOL v = [self nbagc24_boolForKey:defaultName];
    nb24_log_get(@"boolForKey", defaultName, nil, YES, (long long)v);
    return v;
}
- (id)nbagc24_objectForKey:(NSString *)defaultName {
    id v = [self nbagc24_objectForKey:defaultName];
    nb24_log_get(@"objectForKey", defaultName, v, NO, 0);
    return v;
}
@end

static void NBAGCInstallV24ReadHooks(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        int before = gNBAGCV20Swizzled;
        nb20_swz("NSUserDefaults", "integerForKey:", "nbagc24_integerForKey:");
        nb20_swz("NSUserDefaults", "boolForKey:", "nbagc24_boolForKey:");
        nb20_swz("NSUserDefaults", "objectForKey:", "nbagc24_objectForKey:");
        gNBAGCV24ReadHooksReady = 1;
        NBAGCLog(@"v24 read hooks installed: swizzled=%d total=%d", gNBAGCV20Swizzled - before, gNBAGCV20Swizzled);
    });
}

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

// v29: 打印当前进程签名 entitlement（证伪「真 GC 路能不能走」：没有 game-center entitlement 则 GameKit 不认）
static void NBAGCV29LogEntitlements(void) {
    @autoreleasepool {
        NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
        NBAGCLog(@"v29 ENT bundle=%@", bid);
        void *(*createFromSelf)(void *) = (void *(*)(void *))dlsym(RTLD_DEFAULT, "SecTaskCreateFromSelf");
        void *(*copyEnt)(void *, CFStringRef, void **) = (void *(*)(void *, CFStringRef, void **))dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
        if (!createFromSelf || !copyEnt) {
            NBAGCLog(@"v29 ENT no SecTask syms cf=%p ce=%p", (void *)createFromSelf, (void *)copyEnt);
            return;
        }
        void *task = createFromSelf(NULL);
        if (!task) { NBAGCLog(@"v29 ENT task=NULL"); return; }
        const char *keys[4] = {"application-identifier", "com.apple.developer.team-identifier", "com.apple.developer.game-center", "get-task-allow"};
        for (int i = 0; i < 4; i++) {
            CFStringRef k = CFStringCreateWithCString(NULL, keys[i], kCFStringEncodingUTF8);
            CFTypeRef v = (CFTypeRef)copyEnt(task, k, NULL);
            if (v && CFGetTypeID(v) == CFStringGetTypeID()) {
                NBAGCLog(@"v29 ENT %s = %@", keys[i], (__bridge NSString *)v);
            } else if (v) {
                NBAGCLog(@"v29 ENT %s = <nonstring>", keys[i]);
            } else {
                NBAGCLog(@"v29 ENT %s = (nil)", keys[i]);
            }
            if (v) CFRelease(v);
            CFRelease(k);
        }
    }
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
            NBAGCSwizzleInstanceMethod(gkLocal, "fetchItemsForIdentityVerificationSignature:", (IMP)nb_v27_fetchItems, &gOrig_v27_fetchItems);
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

        // App Attest（DeviceCheck）—— v22：撤掉 IsAppAttestPassed 强置，让游戏真正走 app-attest 流程；
        // 这里只装「打日志 + 转真实实现」的包装，观察 gamecenter.vcc 是否调用 generateKey/attestKey/generateAssertion
        NBAGCInstallV22AttestTrace();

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

        NBAGCInstallV20WriteHooks();
        NBAGCInstallV24ReadHooks();
        NBAGCLog(@"installed. bundle=%@ (v29: real GC identity + reentry guard + entitlement dump)", [[NSBundle mainBundle] bundleIdentifier]);
        NBAGCV29LogEntitlements();
        nb_v16_log_gcword("install");
        nb_v17_force_sigbit("install");
        nb_v18_patch_check();
        gNBAGCWriteHooksReady = 1;
    }
}

__attribute__((constructor))
static void NBAGCInit(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NBAGCInstall();
    });
}
