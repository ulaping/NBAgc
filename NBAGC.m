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
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <libkern/OSCacheControl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

static const char *kNBAGCTag = "[NBAGC]";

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
        NSLog(@"%s fake setAuthenticateHandler: reentry cap hit, skip", kNBAGCTag);
        return;
    }
    self.handlerCallCount += 1;
    dispatch_async(dispatch_get_main_queue(), ^{
        NSLog(@"%s fake setAuthenticateHandler -> handler(nil, nil) [authenticated=YES]", kNBAGCTag);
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
        NSLog(@"%s fake fetchItemsForIdentityVerificationSignature -> success (ts=%llu)",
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
    NSLog(@"%s -[GAMECENTER_MANAGER doneGameCenterAuthentication:%@] -> forced nil", kNBAGCTag, error);
    if (gOrig_gcDoneAuth) {
        ((void (*)(id, SEL, id))gOrig_gcDoneAuth)(self, _cmd, nil);
    }
}

// -[VCONLINE_GAMECENTER_MANAGER doneGameCenterAuthentication:] —— 同上
static void nb_hook_vcDoneAuth(id self, SEL _cmd, id error) {
    NSLog(@"%s -[VCONLINE_GAMECENTER_MANAGER doneGameCenterAuthentication:%@] -> forced nil", kNBAGCTag, error);
    if (gOrig_vcDoneAuth) {
        ((void (*)(id, SEL, id))gOrig_vcDoneAuth)(self, _cmd, nil);
    }
}

// -[VCONLINE_GAMECENTER_MANAGER verifyPlayer:publicKeyUrl:signature:salt:timestamp:]
// 原实现：dataWithContentsOfURL(publicKeyUrl) -> SecTrust -> SecKeyRawVerify，void 返回，结果丢弃。
// 直接 no-op，省掉证书下载和验签。
static void nb_hook_vcVerifyPlayer(id self, SEL _cmd, id player, id publicKeyUrl, id signature, id salt, uint64_t timestamp) {
    NSLog(@"%s -[VCONLINE_GAMECENTER_MANAGER verifyPlayer:...] skipped (player=%@ url=%@ saltLen=%lu sigLen=%lu ts=%llu)",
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
    NSLog(@"%s -[DCAppAttestService generateKeyWithCompletionHandler:] -> fake keyId", kNBAGCTag);
    if (!completion) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        completion(kNBAGCFakeKeyID, nil);
    });
}

static void nb_hook_dc_attestKey(id self, SEL _cmd, id keyId, id clientDataHash, void (^completion)(NSData *, NSError *)) {
    NSLog(@"%s -[DCAppAttestService attestKey:%@ clientDataHash:(%lu) completionHandler:] -> fake attestation",
          kNBAGCTag, keyId, (unsigned long)[(NSData *)clientDataHash length]);
    if (!completion) return;
    NSData *attestation = NBAGCFakeBlob(1024);
    dispatch_async(dispatch_get_main_queue(), ^{
        completion(attestation, nil);
    });
}

static void nb_hook_dc_generateAssertion(id self, SEL _cmd, id keyId, id clientDataHash, void (^completion)(NSData *, NSError *)) {
    NSLog(@"%s -[DCAppAttestService generateAssertion:%@ clientDataHash:(%lu) completionHandler:] -> fake assertion",
          kNBAGCTag, keyId, (unsigned long)[(NSData *)clientDataHash length]);
    if (!completion) return;
    NSData *assertion = NBAGCFakeBlob(256);
    dispatch_async(dispatch_get_main_queue(), ^{
        completion(assertion, nil);
    });
}

static BOOL nb_hook_dc_isSupported(id self, SEL _cmd) {
    NSLog(@"%s +[DCAppAttestService isSupported] -> YES", kNBAGCTag);
    return YES;
}

#pragma mark - 排行榜 / 成就上报短路

static void nb_hook_reportAchievement(id self, SEL _cmd, void (^completion)(NSError *)) {
    NSLog(@"%s -[GKAchievement reportAchievementWithCompletionHandler:] -> fake success", kNBAGCTag);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(nil); });
}

static void nb_hook_reportAchievements(id self, SEL _cmd, id achievements, void (^completion)(NSError *)) {
    NSLog(@"%s +[GKAchievement reportAchievements:withCompletionHandler:] -> fake success (%lu)",
          kNBAGCTag, (unsigned long)[(NSArray *)achievements count]);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(nil); });
}

static void nb_hook_loadAchievements(id self, SEL _cmd, void (^completion)(NSArray *, NSError *)) {
    NSLog(@"%s +[GKAchievement loadAchievementsWithCompletionHandler:] -> fake empty", kNBAGCTag);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(@[], nil); });
}

static void nb_hook_reportScore(id self, SEL _cmd, void (^completion)(NSError *)) {
    NSLog(@"%s -[GKScore reportScoreWithCompletionHandler:] -> fake success", kNBAGCTag);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(nil); });
}

static void nb_hook_reportScores(id self, SEL _cmd, id scores, void (^completion)(NSError *)) {
    NSLog(@"%s +[GKScore reportScores:withCompletionHandler:] -> fake success (%lu)",
          kNBAGCTag, (unsigned long)[(NSArray *)scores count]);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(nil); });
}

static void nb_hook_loadLeaderboards(id self, SEL _cmd, void (^completion)(NSArray *, NSError *)) {
    NSLog(@"%s +[GKLeaderboard loadLeaderboardsWithCompletionHandler:] -> fake empty", kNBAGCTag);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(@[], nil); });
}

static void nb_hook_loadScores(id self, SEL _cmd, void (^completion)(NSArray *, NSError *)) {
    NSLog(@"%s -[GKLeaderboard loadScoresWithCompletionHandler:] -> fake empty", kNBAGCTag);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(@[], nil); });
}

#pragma mark - v3：强制 ARCADEONLINE 会话状态 + 网络追踪

// 说明：
//   1) 游戏进入主菜单前走 ARCADEONLINESERVICE_COMPONENT 的会话校验，服务器在 fake GC 身份下会回 403，
//      脚本层据此弹“无法连接服务器”。下面直接把脚本层会查询的几个事件函数改成常量返回：
//        IsSessionValid / HasVerifiedSession / IsAppAttestPassed / IsGameCenterAuthenticated /
//        IsGameCenterAllowedAge -> true
//        GetIsSessionDisabled -> false
//   2) 同一条链路里还有 NSURLSession 请求，顺手把 URL/状态码写到 Documents/nbagc_trace.log，
//      出问题可以直接从“文件”App 里取日志。

static const uint64_t kNBAGCIsSessionValidVMA            = 0x10256E3B4ULL;
static const uint64_t kNBAGCHasVerifiedSessionVMA        = 0x10256E7D4ULL;
static const uint64_t kNBAGCIsAppAttestPassedVMA         = 0x10256E4BCULL;
static const uint64_t kNBAGCIsGameCenterAuthenticatedVMA = 0x10256E16CULL;
static const uint64_t kNBAGCIsGameCenterAllowedAgeVMA    = 0x10256E2ACULL;
static const uint64_t kNBAGCGetIsSessionDisabledVMA      = 0x10256E8DCULL;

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

static uintptr_t NBAGCMainSlide(void) {
    static uintptr_t slide = 0;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(0);
        slide = (uintptr_t)hdr - (uintptr_t)0x100000000ULL;
    });
    return slide;
}

// 把函数开头两条指令换成 `mov w0, #imm; ret`（bool 返回）
static void NBAGCPatchBoolRet(uint64_t vmaddr, BOOL retTrue, const char *name) {
    uintptr_t addr = (uintptr_t)(vmaddr + NBAGCMainSlide());
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 0x4000;
    uintptr_t page = addr & ~((uintptr_t)ps - 1);
    vm_size_t span = (vm_size_t)(addr - page) + 8;
    span = (span + (vm_size_t)ps - 1) & ~((vm_size_t)ps - 1);

    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)page, span, false,
                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        NBAGCLog(@"patch %s vm_protect failed kr=%d addr=%#lx", name, kr, (unsigned long)addr);
        return;
    }
    uint32_t before = *(volatile uint32_t *)addr;
    uint32_t insns[2] = { retTrue ? 0x52800020u : 0x52800000u, 0xD65F03C0u }; // mov w0,#1/0 ; ret
    memcpy((void *)addr, insns, sizeof(insns));
    __builtin___clear_cache((char *)addr, (char *)(addr + 8));
    sys_icache_invalidate((void *)addr, 8);
    vm_protect(mach_task_self(), (vm_address_t)page, span, false, VM_PROT_READ | VM_PROT_EXECUTE);
    NBAGCLog(@"patched %-34s @ %#lx  %#x -> mov w0,#%d; ret", name, (unsigned long)addr, before, retTrue ? 1 : 0);
}

static void NBAGCForceArcadeOnlineSession(void) {
    NBAGCLog(@"slide=%#lx base=%p", (unsigned long)NBAGCMainSlide(), _dyld_get_image_header(0));
    NBAGCPatchBoolRet(kNBAGCIsSessionValidVMA,            YES, "IsSessionValidWithId");
    NBAGCPatchBoolRet(kNBAGCHasVerifiedSessionVMA,        YES, "HasVerifiedSessionWithId");
    NBAGCPatchBoolRet(kNBAGCIsAppAttestPassedVMA,         YES, "IsAppAttestPassedWithId");
    NBAGCPatchBoolRet(kNBAGCIsGameCenterAuthenticatedVMA, YES, "IsGameCenterAuthenticatedWithId");
    NBAGCPatchBoolRet(kNBAGCIsGameCenterAllowedAgeVMA,    YES, "IsGameCenterAllowedAgeWithId");
    NBAGCPatchBoolRet(kNBAGCGetIsSessionDisabledVMA,      NO,  "GetIsSessionDisabledWithId");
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
            NSLog(@"%s NSURLSession dataTaskWithRequest:completionHandler: swizzled", kNBAGCTag);
        } else {
            NSLog(@"%s NSURLSession swizzle skipped (m1=%p m2=%p)", kNBAGCTag, m1, m2);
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
        NSLog(@"%s class nil for +%s", kNBAGCTag, name);
        return;
    }
    SEL sel = sel_registerName(name);
    Method m = class_getClassMethod(cls, sel);
    if (!m) {
        NSLog(@"%s class method %s not found on %s", kNBAGCTag, name, class_getName(cls));
        return;
    }
    IMP old = method_setImplementation(m, newImp);
    if (outOld) *outOld = old;
    NSLog(@"%s hooked +[%s %s]", kNBAGCTag, class_getName(cls), name);
}

static void NBAGCSwizzleInstanceMethod(Class cls, const char *name, IMP newImp, IMP *outOld) {
    if (!cls) {
        NSLog(@"%s class nil for -%s", kNBAGCTag, name);
        return;
    }
    SEL sel = sel_registerName(name);
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) {
        NSLog(@"%s instance method %s not found on %s", kNBAGCTag, name, class_getName(cls));
        return;
    }
    IMP old = method_setImplementation(m, newImp);
    if (outOld) *outOld = old;
    NSLog(@"%s hooked -[%s %s]", kNBAGCTag, class_getName(cls), name);
}

static void NBAGCInstall(void) {
    @autoreleasepool {
        // GameKit
        Class gkLocal = NBAGCFindClass("GKLocalPlayer",
                                       "/System/Library/Frameworks/GameKit.framework/GameKit");
        if (gkLocal) {
            NBAGCSwizzleClassMethod(gkLocal, "localPlayer", (IMP)nb_hook_localPlayer, (IMP *)&gOrig_localPlayer);
            NBAGCSwizzleClassMethod(gkLocal, "local", (IMP)nb_hook_local, (IMP *)&gOrig_local);
        } else {
            NSLog(@"%s GKLocalPlayer not found (GameKit not loaded?)", kNBAGCTag);
        }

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
            NSLog(@"%s DCAppAttestService not found", kNBAGCTag);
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

        NBAGCForceArcadeOnlineSession();

        NBAGCLog(@"installed. bundle=%@", [[NSBundle mainBundle] bundleIdentifier]);
    }
}

__attribute__((constructor))
static void NBAGCInit(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NBAGCInstall();
    });
}
