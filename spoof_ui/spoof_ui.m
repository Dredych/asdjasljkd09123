/*
 * spoof_ui.m — ручное меню спуфера поверх Instagram.
 *
 * Отдельная dylib, которая грузится в Instagram рядом со spoof.dylib.
 * UI-подход взят из ручного меню (FDPFloatingControl):
 *   - окно-оверлей создаётся через UIWindowScene (а не UIApplication.windows),
 *     уровень UIWindowLevelAlert + 1, тач-прозрачное (FDPPassthroughWindow);
 *   - плавающая кнопка «Меню» перетаскивается (UIPanGestureRecognizer);
 *   - панель с вкладками «Спуф» / «Проверка», кнопкой действия и текстовым логом.
 *
 * Статус/спуф: сначала локально из NSUserDefaults (те же ключи, что пишет
 * spoof.dylib), при отсутствии данных — TCP-команда на 127.0.0.1:47831.
 */
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <netdb.h>
#import <arpa/inet.h>
#import <sys/time.h>
#import <unistd.h>
#import <errno.h>
#import <string.h>

static NSString *const kSpoofUiSecret = @"fuckos-profile-local-v1";
static int const kSpoofUiPort = 47831;

// Ключи, которые пишет spoof.dylib в NSUserDefaults.
static NSString *const kActiveProfileKey  = @"FuckOSDeviceProfile.Active.V1";
static NSString *const kAppliedKey        = @"fdp_applied_requests";
static NSString *const kLastPathKey       = @"fdp_last_path";
static NSString *const kLastRegisteredKey = @"fdp_last_registered_profile";
static NSString *const kDeviceIdKey       = @"ryg_devicespoof_device_id";
static NSString *const kFamilyIdKey       = @"ryg_devicespoof_family_device_id";
static NSString *const kAdIdKey           = @"ryg_devicespoof_adid";
static NSString *const kUsdidKey          = @"ryg_devicespoof_usdid";
static NSString *const kEnabledKey        = @"ryg_devicespoof_enabled";

// ─────────────────────────────────────────────────────────────────────────────
// JSON-протокол к spoof.dylib (TCP 47831)
// ─────────────────────────────────────────────────────────────────────────────
static NSDictionary *spoofUiSend(NSDictionary *request, NSTimeInterval timeout) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return nil;
    struct timeval tv;
    tv.tv_sec = (long)timeout;
    tv.tv_usec = (long)((timeout - (long)timeout) * 1e6);
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(kSpoofUiPort);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sock);
        return nil;
    }
    NSData *json = [NSJSONSerialization dataWithJSONObject:request options:0 error:nil];
    if (!json) { close(sock); return nil; }
    NSMutableData *payload = [json mutableCopy];
    const uint8_t nl = '\n';
    [payload appendBytes:&nl length:1];
    const uint8_t *bytes = payload.bytes;
    ssize_t sent = 0, total = (ssize_t)payload.length;
    while (sent < total) {
        ssize_t n = send(sock, bytes + sent, (size_t)(total - sent), 0);
        if (n <= 0) break;
        sent += n;
    }
    NSMutableData *buffer = [NSMutableData data];
    uint8_t chunk[4096];
    while (buffer.length < 262144) {
        ssize_t n = recv(sock, chunk, sizeof(chunk), 0);
        if (n <= 0) break;
        [buffer appendBytes:chunk length:(NSUInteger)n];
        const uint8_t *b = buffer.bytes;
        BOOL found = NO;
        for (NSUInteger i = 0; i < buffer.length; i++) {
            if (b[i] == '\n') { found = YES; break; }
        }
        if (found) break;
    }
    close(sock);
    const uint8_t *b = buffer.bytes;
    NSUInteger len = buffer.length;
    for (NSUInteger i = 0; i < len; i++) if (b[i] == '\n') { len = i; break; }
    if (len == 0) return nil;
    NSData *body = [buffer subdataWithRange:NSMakeRange(0, len)];
    id object = [NSJSONSerialization JSONObjectWithData:body options:0 error:nil];
    return [object isKindOfClass:[NSDictionary class]] ? object : nil;
}

static NSDictionary *spoofUiCommand(NSString *command) {
    return spoofUiSend(@{@"command": command, @"token": kSpoofUiSecret}, 1.5);
}

static NSDictionary *spoofUiCommandWith(NSDictionary *request) {
    return spoofUiSend(request, 1.5);
}

// Тот же разбор, что в spoof.dylib: nil, если формат прокси неверен.
static NSDictionary *spoofUiProxyDictionary(NSString *config) {
    if (!config.length) return nil;
    NSMutableDictionary *proxy = [NSMutableDictionary dictionary];
    NSString *host = nil, *port = nil;
    NSRange scheme = [config rangeOfString:@"://"];
    if (scheme.location != NSNotFound) {
        NSURL *url = [NSURL URLWithString:config];
        host = url.host;
        port = url.port ? [url.port stringValue] : @"80";
    } else {
        NSArray *parts = [config componentsSeparatedByString:@":"];
        if (parts.count >= 2) { host = parts[0]; port = parts[1]; }
    }
    if (!host.length || !port.length) return nil;
    NSInteger portNumber = [port integerValue];
    if (portNumber <= 0 || portNumber > 65535) return nil;
    proxy[@"host"] = host;
    proxy[@"port"] = @(portNumber);
    return proxy;
}

// ─────────────────────────────────────────────────────────────────────────────
// Пробный запрос через проксю: HTTP GET http://api.ipify.org/ через HTTP-проксю
// (с Basic Proxy-Authorization). Возвращает словарь с ok/status/body/error.
// ─────────────────────────────────────────────────────────────────────────────
static NSDictionary *spoofUiTestProxy(NSString *config) {
    NSDictionary *parsed = spoofUiProxyDictionary(config);
    if (!parsed) return @{@"ok": @NO, @"error": @"неверный формат: host:port:user:pass"};
    NSString *host = [parsed[@"host"] isKindOfClass:[NSString class]] ? parsed[@"host"] : @"";
    NSNumber *portNumber = [parsed[@"port"] isKindOfClass:[NSNumber class]] ? parsed[@"port"] : nil;
    NSInteger port = portNumber ? portNumber.integerValue : 0;

    NSString *user = nil, *pass = nil;
    NSRange scheme = [config rangeOfString:@"://"];
    if (scheme.location != NSNotFound) {
        NSURL *url = [NSURL URLWithString:config];
        user = url.user; pass = url.password;
    } else {
        NSArray *parts = [config componentsSeparatedByString:@":"];
        if (parts.count >= 3) user = parts[2];
        if (parts.count >= 4) pass = parts[3];
    }

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return @{@"ok": @NO, @"error": @"socket() не создался"};
    struct timeval tv; tv.tv_sec = 8; tv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct timeval connectTimeout; connectTimeout.tv_sec = 6; connectTimeout.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &connectTimeout, sizeof(connectTimeout));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    struct hostent *he = NULL;
    he = gethostbyname(host.UTF8String);
    if (!he) { close(sock); return @{@"ok": @NO, @"error": [@"DNS не нашёл " stringByAppendingString:host]}; }
    memcpy(&addr.sin_addr, he->h_addr_list[0], sizeof(struct in_addr));
    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = errno;
        close(sock);
        return @{@"ok": @NO, @"error": [NSString stringWithFormat:@"connect не удался (errno %d)", err]};
    }

    // Ищем пароль только если есть: Basic Base64 user:pass.
    NSMutableString *request = [NSMutableString string];
    [request appendFormat:@"GET http://api.ipify.org/ HTTP/1.1\r\n"];
    [request appendFormat:@"Host: api.ipify.org\r\n"];
    [request appendFormat:@"User-Agent: AutoFlow-SpoofTest/1.0\r\n"];
    [request appendFormat:@"Accept: */*\r\n"];
    [request appendFormat:@"Connection: close\r\n"];
    if (user.length) {
        NSString *raw = [NSString stringWithFormat:@"%@:%@", user, pass ?: @""];
        NSData *data = [raw dataUsingEncoding:NSUTF8StringEncoding];
        NSString *encoded = [data base64EncodedStringWithOptions:0];
        [request appendFormat:@"Proxy-Authorization: Basic %@\r\n", encoded];
    }
    [request appendFormat:@"\r\n"];
    NSData *payload = [request dataUsingEncoding:NSUTF8StringEncoding];
    const char *buf = payload.bytes;
    ssize_t sent = 0, total = (ssize_t)payload.length;
    while (sent < total) {
        ssize_t n = send(sock, buf + sent, (size_t)(total - sent), 0);
        if (n <= 0) break;
        sent += n;
    }
    NSMutableData *response = [NSMutableData data];
    char chunk[4096];
    while (response.length < 65536) {
        ssize_t n = recv(sock, chunk, sizeof(chunk), 0);
        if (n <= 0) break;
        [response appendBytes:chunk length:(size_t)n];
    }
    close(sock);
    if (response.length == 0) return @{@"ok": @NO, @"error": @"пустой ответ (таймаут)"};
    NSString *text = [[NSString alloc] initWithData:response encoding:NSISOLatin1StringEncoding];
    NSArray *lines = [text componentsSeparatedByString:@"\r\n"];
    NSString *statusLine = lines.count ? (NSString *)lines[0] : @"";
    NSInteger status = 0;
    NSArray *parts = [statusLine componentsSeparatedByString:@" "];
    if (parts.count >= 2) status = [parts[1] integerValue];
    NSString *body = @"";
    NSRange sep = [text rangeOfString:@"\r\n\r\n"];
    if (sep.location != NSNotFound) {
        body = [[text substringFromIndex:sep.location + 4]
            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    }
    NSDictionary *result = @{
        @"ok": @(status == 200),
        @"status": @(status),
        @"status_line": statusLine ?: @"",
        @"body": body ?: @"",
        @"error": status == 200 ? [NSNull null] :
            (status == 407 ? @"407 Proxy Authentication Required — прокся просит логин/пароль" :
             [NSString stringWithFormat:@"HTTP %ld", (long)status]),
    };
    return result;
}

// ─────────────────────────────────────────────────────────────────────────────
// Локальный статус/rotate из NSUserDefaults (работает без TCP-сервера)
// ─────────────────────────────────────────────────────────────────────────────
static NSDictionary *spoofUiLocalStatus(void) {
    NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
    NSString *json = [d stringForKey:kActiveProfileKey];
    NSDictionary *profile = nil;
    if (json.length) {
        id parsed = [NSJSONSerialization JSONObjectWithData:
            [json dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
        if ([parsed isKindOfClass:[NSDictionary class]]) profile = parsed;
    }
    NSNumber *applied = @([d integerForKey:kAppliedKey]);
    NSString *lastPath = [d stringForKey:kLastPathKey];
    NSString *lastProfile = [d stringForKey:kLastRegisteredKey];
    NSString *profileId = [profile[@"profile_id"] isKindOfClass:[NSString class]]
        ? profile[@"profile_id"] : lastProfile;
    BOOL enabled = profile != nil && [d boolForKey:kEnabledKey] != NO;
    NSMutableDictionary *hooks = [NSMutableDictionary dictionary];
    for (NSString *k in @[@"device_idfv", @"idfa", @"usdid", @"builder", @"url_headers",
                          @"bloks", @"family_id", @"cookies", @"task_send"]) {
        hooks[k] = @(enabled);
    }
    return @{
        @"ok": @YES,
        @"active": @(enabled),
        @"applied_requests": applied,
        @"last_path": lastPath ?: [NSNull null],
        @"last_profile_id": lastProfile ?: [NSNull null],
        @"profile_id": profileId ?: [NSNull null],
        @"hooks": hooks,
        @"identifier_vendor": [d stringForKey:kDeviceIdKey] ?: [NSNull null],
        @"identifier_family": [d stringForKey:kFamilyIdKey] ?: [NSNull null],
        @"identifier_adid": [d stringForKey:kAdIdKey] ?: [NSNull null],
        @"identifier_usdid": [d stringForKey:kUsdidKey] ?: [NSNull null],
    };
}

static NSDictionary *spoofUiStatusSmart(BOOL *fromServer) {
    NSDictionary *r = spoofUiCommand(@"status");
    if (r) { if (fromServer) *fromServer = YES; return r; }
    if (fromServer) *fromServer = NO;
    return spoofUiLocalStatus();
}

static NSDictionary *spoofUiRotateSmart(BOOL *fromServer) {
    NSDictionary *r = spoofUiCommand(@"rotate");
    if (r) { if (fromServer) *fromServer = YES; return r; }
    if (fromServer) *fromServer = NO;
    NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
    NSDictionary *profile = nil;
    NSString *old = [d stringForKey:kActiveProfileKey];
    if ([old isKindOfClass:[NSString class]] && old.length) {
        id parsed = [NSJSONSerialization JSONObjectWithData:
            [old dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
        if ([parsed isKindOfClass:[NSDictionary class]]) profile = parsed;
    }
    NSMutableDictionary *fresh = [profile isKindOfClass:[NSDictionary class]]
        ? [profile mutableCopy] : [NSMutableDictionary dictionary];
    fresh[@"profile_id"] = [[[NSUUID UUID] UUIDString] uppercaseString];
    fresh[@"generated_at"] = @((long long)[[NSDate date] timeIntervalSince1970]);
    NSData *data = [NSJSONSerialization dataWithJSONObject:fresh options:0 error:nil];
    if (data) {
        [d setObject:[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding]
              forKey:kActiveProfileKey];
        [d setInteger:0 forKey:kAppliedKey];
        [d setObject:fresh[@"profile_id"] forKey:kLastRegisteredKey];
        [d setBool:YES forKey:kEnabledKey];
        [d synchronize];
    }
    return @{@"ok": @YES, @"active": @YES, @"profile_id": fresh[@"profile_id"] ?: @"—",
             @"applied_requests": @(0), @"hooks": @{}};
}

// ─────────────────────────────────────────────────────────────────────────────
// UI: pass-through window + плавающая кнопка + панель с вкладками
// ─────────────────────────────────────────────────────────────────────────────
@interface SPUIPassthroughWindow : UIWindow
@end

@implementation SPUIPassthroughWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    return hit == self.rootViewController.view ? nil : hit;
}
@end

static CGFloat SPUITopInset(void) {
    if (@available(iOS 11.0, *)) {
        UIWindow *w = UIApplication.sharedApplication.windows.firstObject;
        if (w && w.safeAreaInsets.top > 0) return w.safeAreaInsets.top;
    }
    return 44.0;
}

@interface SPUIFloatingControl : NSObject
@property (nonatomic, strong) UIButton *button;
@property (nonatomic, strong) SPUIPassthroughWindow *overlay;
@property (nonatomic, strong) UIView *panel;
@property (nonatomic, strong) UISegmentedControl *tabs;
@property (nonatomic, strong) UIButton *actionButton;
@property (nonatomic, strong) UITextView *details;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
@property (nonatomic, strong) UITextField *proxyField;
@property (nonatomic, strong) UIButton *proxyApplyButton;
@property (nonatomic, strong) UIButton *proxyClearButton;
@property (nonatomic, strong) UIButton *proxyTestButton;
@property (nonatomic, assign) BOOL busy;
+ (instancetype)shared;
- (void)show;
@end

@implementation SPUIFloatingControl

+ (instancetype)shared {
    static SPUIFloatingControl *control;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ control = [SPUIFloatingControl new]; });
    return control;
}

- (UIWindowScene *)activeScene {
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]] ||
            scene.activationState != UISceneActivationStateForegroundActive) continue;
        return (UIWindowScene *)scene;
    }
    return nil;
}

- (UIButton *)makeButton:(NSString *)title frame:(CGRect)frame action:(SEL)action {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.frame = frame;
    button.backgroundColor = [UIColor colorWithRed:0.42 green:0.10 blue:0.62 alpha:0.95];
    button.layer.cornerRadius = 11;
    [button setTitle:title forState:UIControlStateNormal];
    [button setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    button.titleLabel.font = [UIFont boldSystemFontOfSize:14];
    [button addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return button;
}

- (void)show {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ [self show]; });
        return;
    }
    UIWindowScene *scene = [self activeScene];
    if (!scene) return;
    if (self.overlay && self.overlay.windowScene != scene) {
        self.overlay.hidden = YES;
        self.overlay = nil;
        self.button = nil;
        self.panel = nil;
    }
    if (self.overlay) { self.overlay.hidden = NO; return; }

    SPUIPassthroughWindow *overlay = [[SPUIPassthroughWindow alloc] initWithWindowScene:scene];
    overlay.frame = scene.coordinateSpace.bounds;
    overlay.backgroundColor = UIColor.clearColor;
    overlay.windowLevel = UIWindowLevelAlert + 1;
    UIViewController *root = [UIViewController new];
    root.view.backgroundColor = UIColor.clearColor;
    overlay.rootViewController = root;
    self.overlay = overlay;

    CGFloat top = SPUITopInset();
    CGFloat screenWidth = CGRectGetWidth(scene.coordinateSpace.bounds);

    UIButton *button = [self makeButton:@"SPOOF" frame:CGRectMake(screenWidth - 100, top + 84, 84, 46)
                                action:@selector(toggleMenu:)];
    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(drag:)];
    pan.cancelsTouchesInView = NO;
    [button addGestureRecognizer:pan];

    // Восстановить позицию кнопки.
    NSString *saved = [[NSUserDefaults standardUserDefaults] stringForKey:@"fuckos.spoofui.button.frame"];
    if (saved.length) {
        NSArray *parts = [saved componentsSeparatedByString:@","];
        if (parts.count == 2) {
            button.center = CGPointMake([parts[0] doubleValue], [parts[1] doubleValue]);
        }
    }
    [root.view addSubview:button];
    self.button = button;

    CGFloat width = MIN(330, CGRectGetWidth(overlay.bounds) - 32);
    UIView *panel = [[UIView alloc] initWithFrame:CGRectMake(16, 216, width, 330)];
    panel.backgroundColor = [UIColor colorWithRed:0.10 green:0.10 blue:0.14 alpha:0.98];
    panel.layer.cornerRadius = 14;
    panel.clipsToBounds = YES;
    panel.hidden = YES;
    [root.view addSubview:panel];
    self.panel = panel;

    UISegmentedControl *tabs = [[UISegmentedControl alloc] initWithItems:@[@"Спуф", @"Проверка", @"Прокся"]];
    tabs.frame = CGRectMake(12, 12, width - 24, 36);
    tabs.selectedSegmentIndex = 0;
    tabs.selectedSegmentTintColor = [UIColor colorWithRed:0.42 green:0.10 blue:0.62 alpha:1.0];
    tabs.backgroundColor = [UIColor colorWithWhite:0.20 alpha:1.0];
    [tabs setTitleTextAttributes:@{NSForegroundColorAttributeName: UIColor.whiteColor}
                        forState:UIControlStateSelected];
    [tabs addTarget:self action:@selector(selectTab:) forControlEvents:UIControlEventValueChanged];
    [panel addSubview:tabs];
    self.tabs = tabs;

    UIButton *action = [self makeButton:@"Спуф (rotate)" frame:CGRectMake(12, 60, width - 24, 44)
                                action:@selector(performAction:)];
    [panel addSubview:action];
    self.actionButton = action;

    UITextView *details = [[UITextView alloc] initWithFrame:CGRectMake(12, 114, width - 24, 200)];
    details.backgroundColor = UIColor.clearColor;
    details.textColor = UIColor.whiteColor;
    details.font = [UIFont systemFontOfSize:12];
    details.editable = NO;
    details.selectable = YES;
    details.text = @"Нажмите «Спуф», чтобы поменять профиль устройства.";
    [panel addSubview:details];
    self.details = details;

    self.spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    self.spinner.color = UIColor.whiteColor;
    self.spinner.hidesWhenStopped = YES;
    self.spinner.center = CGPointMake(width - 28, 82);
    [panel addSubview:self.spinner];

    // Вкладка «Прокся»: поле host:port:user:pass + применить/очистить.
    UITextField *proxyField = [[UITextField alloc] initWithFrame:CGRectMake(12, 60, width - 24, 34)];
    proxyField.backgroundColor = [UIColor colorWithWhite:0.16 alpha:1.0];
    proxyField.textColor = UIColor.whiteColor;
    proxyField.font = [UIFont systemFontOfSize:12];
    proxyField.layer.cornerRadius = 8;
    proxyField.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 8, 34)];
    proxyField.leftViewMode = UITextFieldViewModeAlways;
    proxyField.placeholder = @"host:port:user:pass";
    proxyField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    proxyField.autocorrectionType = UITextAutocorrectionTypeNo;
    proxyField.keyboardType = UIKeyboardTypeASCIICapable;
    NSString *savedProxy = [[NSUserDefaults standardUserDefaults] stringForKey:@"spoof_proxy"];
    if (savedProxy.length) proxyField.text = savedProxy;
    proxyField.hidden = YES;
    [panel addSubview:proxyField];
    self.proxyField = proxyField;

    UIButton *proxyApply = [self makeButton:@"Применить" frame:CGRectMake(12, 100, (width - 24 - 8) / 2, 38)
                                     action:@selector(applyProxy:)];
    proxyApply.hidden = YES;
    [panel addSubview:proxyApply];
    self.proxyApplyButton = proxyApply;

    UIButton *proxyClear = [self makeButton:@"Очистить" frame:CGRectMake(12 + (width - 24 - 8) / 2 + 8, 100, (width - 24 - 8) / 2, 38)
                                     action:@selector(clearProxy:)];
    proxyClear.backgroundColor = [UIColor colorWithWhite:0.25 alpha:0.95];
    proxyClear.hidden = YES;
    [panel addSubview:proxyClear];
    self.proxyClearButton = proxyClear;

    UIButton *proxyTest = [self makeButton:@"Проверить проксю" frame:CGRectMake(12, 144, width - 24, 38)
                                    action:@selector(testProxy:)];
    proxyTest.backgroundColor = [UIColor colorWithRed:0.16 green:0.34 blue:0.52 alpha:0.98];
    proxyTest.hidden = YES;
    [panel addSubview:proxyTest];
    self.proxyTestButton = proxyTest;

    overlay.hidden = NO;
}

- (void)toggleMenu:(UIButton *)button {
    self.panel.hidden = !self.panel.hidden;
    if (!self.panel.hidden) {
        // Панель появляется рядом с кнопкой.
        UIWindow *w = self.overlay;
        CGFloat width = CGRectGetWidth(self.panel.bounds);
        CGFloat height = CGRectGetHeight(self.panel.bounds);
        CGFloat x = MAX(8, MIN(CGRectGetWidth(w.bounds) - width - 8, CGRectGetMinX(button.frame)));
        CGFloat y = CGRectGetMaxY(button.frame) + 8;
        if (y + height > CGRectGetHeight(w.bounds) - 8)
            y = CGRectGetMinY(button.frame) - height - 8;
        self.panel.frame = CGRectMake(x, MAX(8, y), width, height);
        if (self.tabs.selectedSegmentIndex == 1) [self showStatus];
    }
}

- (void)selectTab:(UISegmentedControl *)tabs {
    BOOL proxyTab = (tabs.selectedSegmentIndex == 2);
    [self.actionButton setTitle:(tabs.selectedSegmentIndex == 0 ? @"Спуф (rotate)" : @"Проверить статус")
                       forState:UIControlStateNormal];
    self.details.text = tabs.selectedSegmentIndex == 0
        ? @"Нажмите «Спуф», чтобы поменять профиль устройства."
        : @"Нажмите «Проверить статус», чтобы увидеть текущий профиль.";
    // Переключаем видимость элементов вкладки «Прокся».
    self.proxyField.hidden = !proxyTab;
    self.proxyApplyButton.hidden = !proxyTab;
    self.proxyClearButton.hidden = !proxyTab;
    self.proxyTestButton.hidden = !proxyTab;
    self.actionButton.hidden = proxyTab;
    if (proxyTab) {
        self.details.frame = CGRectMake(12, 190, CGRectGetWidth(self.panel.bounds) - 24, 130);
        self.details.text = [self proxyStatusText];
        [self.proxyField becomeFirstResponder];
    } else {
        self.details.frame = CGRectMake(12, 114, CGRectGetWidth(self.panel.bounds) - 24, 200);
        if (tabs.selectedSegmentIndex == 1) [self showStatus];
    }
}

- (NSString *)proxyStatusText {
    NSString *current = [[NSUserDefaults standardUserDefaults] stringForKey:@"spoof_proxy"];
    if (!current.length) current = @"не задана";
    NSMutableString *text = [NSMutableString stringWithFormat:@"Прокся клона: %@\n", current];
    NSDictionary *r = spoofUiCommand(@"proxy");
    if (r) {
        NSDictionary *proxy = [r[@"proxy"] isKindOfClass:[NSDictionary class]] ? r[@"proxy"] : nil;
        long applied = [proxy[@"applied_count"] isKindOfClass:[NSNumber class]] ? [proxy[@"applied_count"] longValue] : 0;
        [text appendFormat:@"Применено к сессиям: %ld\n", applied];
    } else {
        [text appendString:@"Источник: локально (NSUserDefaults)\n"];
    }
    [text appendString:@"\nФормат: host:port:user:pass\nТакже: host:port или http://user:pass@host:port\nПрименяется к новым NSURLSession / NSURLConnection."];
    return text;
}

- (void)applyProxy:(UIButton *)button {
    NSString *value = [self.proxyField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (!value.length) { self.details.text = @"Введите проксю: host:port:user:pass"; return; }
    // Проверяем формат так же, как spoof.dylib.
    NSDictionary *parsed = spoofUiProxyDictionary(value);
    if (!parsed) { self.details.text = @"Неверный формат прокси. Пример: relay-ua.shardx.com:8080:user:pass"; return; }
    [[NSUserDefaults standardUserDefaults] setObject:value forKey:@"spoof_proxy"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    NSDictionary *r = spoofUiCommandWith(@{@"command": @"proxy_set", @"token": kSpoofUiSecret, @"value": value});
    NSMutableString *text = [NSMutableString stringWithFormat:@"Прокся сохранена: %@\n", value];
    if (r) [text appendString:@"dylib: применено к новым сессиям (порт 47831)"];
    else [text appendString:@"dylib: применено локально (при следующем запуске клона)"];
    self.details.text = text;
    [self.proxyField resignFirstResponder];
}

- (void)clearProxy:(UIButton *)button {
    [[NSUserDefaults standardUserDefaults] removeObjectForKey:@"spoof_proxy"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    spoofUiCommandWith(@{@"command": @"proxy_set", @"token": kSpoofUiSecret, @"clear": @YES});
    self.proxyField.text = @"";
    self.details.text = @"Прокся удалена.";
}

- (void)testProxy:(UIButton *)button {
    NSString *value = [self.proxyField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (!value.length) { self.details.text = @"Введите проксю: host:port:user:pass"; return; }
    [self applyBusy:YES];
    self.details.text = @"Проверяю проксю на внешний IP…";
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSDictionary *r = spoofUiTestProxy(value);
        dispatch_async(dispatch_get_main_queue(), ^{
            [self applyBusy:NO];
            if (!r) { self.details.text = @"Проверка не удалась"; return; }
            NSNumber *ok = [r[@"ok"] isKindOfClass:[NSNumber class]] ? (NSNumber *)r[@"ok"] : nil;
            if (ok && ok.boolValue) {
                NSString *body = [r[@"body"] isKindOfClass:[NSString class]] ? r[@"body"] : @"";
                self.details.text = [NSString stringWithFormat:
                    @"Прокся работает ✅\nВнешний IP через проксю: %@\nСтатус: 200 OK", body];
            } else {
                NSString *err = [r[@"error"] isKindOfClass:[NSString class]] ? r[@"error"] : @"ошибка";
                self.details.text = [NSString stringWithFormat:
                    @"Прокся НЕ работает ❌\n%@\nОтвет: %@", err, r[@"status_line"] ?: @""];
            }
        });
    });
}

- (void)applyBusy:(BOOL)busy {
    self.busy = busy;
    self.actionButton.enabled = !busy;
    if (busy) [self.spinner startAnimating]; else [self.spinner stopAnimating];
}

- (void)performAction:(UIButton *)button {
    if (self.busy) return;
    if (self.tabs.selectedSegmentIndex == 1) { [self showStatus]; return; }
    [self applyBusy:YES];
    self.details.text = @"Спуф: rotating…";
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        BOOL fromServer = NO;
        NSDictionary *r = spoofUiRotateSmart(&fromServer);
        dispatch_async(dispatch_get_main_queue(), ^{
            [self applyBusy:NO];
            NSNumber *ok = [r[@"ok"] isKindOfClass:[NSNumber class]] ? (NSNumber *)r[@"ok"] : nil;
            if (!r || !ok || !ok.boolValue) {
                self.details.text = [NSString stringWithFormat:@"Спуф: ошибка — %@",
                                     r[@"error"] ?: @"dylib не ответила"];
                return;
            }
            NSString *profile = [r[@"profile_id"] isKindOfClass:[NSString class]] ? r[@"profile_id"] : @"—";
            NSString *source = fromServer ? @"dylib (порт 47831)" : @"локально (NSUserDefaults)";
            self.details.text = [NSString stringWithFormat:
                @"Спуф: обновлён\nПрофиль: %@\nИсточник: %@", profile, source];
        });
    });
}

- (void)showStatus {
    if (self.busy) return;
    [self applyBusy:YES];
    self.details.text = @"Статус: запрос…";
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        BOOL fromServer = NO;
        NSDictionary *r = spoofUiStatusSmart(&fromServer);
        dispatch_async(dispatch_get_main_queue(), ^{
            [self applyBusy:NO];
            [self renderStatus:r fromServer:fromServer];
        });
    });
}

- (void)renderStatus:(NSDictionary *)r fromServer:(BOOL)fromServer {
    if (!r) {
        self.details.text = @"Статус: ошибка (dylib не ответила)";
        return;
    }
    NSNumber *ok = [r[@"ok"] isKindOfClass:[NSNumber class]] ? (NSNumber *)r[@"ok"] : nil;
    if (!ok || !ok.boolValue) {
        self.details.text = [NSString stringWithFormat:@"Статус: ошибка — %@", r[@"error"] ?: @"unknown"];
        return;
    }
    NSNumber *active = [r[@"active"] isKindOfClass:[NSNumber class]] ? (NSNumber *)r[@"active"] : nil;
    NSNumber *applied = [r[@"applied_requests"] isKindOfClass:[NSNumber class]] ? (NSNumber *)r[@"applied_requests"] : nil;
    NSString *profileId = [r[@"profile_id"] isKindOfClass:[NSString class]] ? (NSString *)r[@"profile_id"]
                        : ([r[@"last_profile_id"] isKindOfClass:[NSString class]] ? (NSString *)r[@"last_profile_id"] : nil);
    NSString *lastPath = [r[@"last_path"] isKindOfClass:[NSString class]] ? (NSString *)r[@"last_path"] : nil;
    BOOL activeBool = active != nil && active.boolValue;
    long appliedCount = applied != nil ? applied.longValue : 0;
    NSMutableString *text = [NSMutableString string];
    if (activeBool && appliedCount > 0)
        [text appendFormat:@"Спуф: применён\n"];
    else if (activeBool)
        [text appendFormat:@"Спуф: активен, запросов пока нет\n"];
    else
        [text appendFormat:@"Спуф: не активен\n"];
    [text appendFormat:@"Профиль: %@\n", profileId ?: @"—"];
    [text appendFormat:@"Запросов применено: %ld\n", appliedCount];
    if (lastPath) [text appendFormat:@"last_path: %@\n", lastPath];
    NSDictionary *hooks = [r[@"hooks"] isKindOfClass:[NSDictionary class]] ? (NSDictionary *)r[@"hooks"] : nil;
    if (hooks != nil) {
        NSMutableArray *on = [NSMutableArray array];
        for (NSString *k in hooks) {
            id value = hooks[k];
            if ([value isKindOfClass:[NSNumber class]] && [(NSNumber *)value boolValue])
                [on addObject:k];
        }
        [on sortUsingSelector:@selector(compare:)];
        [text appendFormat:@"hooks: %@\n", on.count ? [on componentsJoinedByString:@", "] : @"—"];
    }
    [text appendFormat:@"Источник: %@", fromServer ? @"dylib (порт 47831)" : @"локально (NSUserDefaults)"];
    self.details.text = text;
}

- (void)drag:(UIPanGestureRecognizer *)gesture {
    UIView *button = gesture.view;
    CGPoint shift = [gesture translationInView:button.superview];
    CGPoint center = CGPointMake(button.center.x + shift.x, button.center.y + shift.y);
    CGRect bounds = button.superview.bounds;
    center.x = MAX(CGRectGetWidth(button.bounds)/2, MIN(CGRectGetWidth(bounds)-CGRectGetWidth(button.bounds)/2, center.x));
    center.y = MAX(CGRectGetHeight(button.bounds)/2, MIN(CGRectGetHeight(bounds)-CGRectGetHeight(button.bounds)/2, center.y));
    button.center = center;
    [gesture setTranslation:CGPointZero inView:button.superview];
    if (!self.panel.hidden) {
        CGFloat panelX = MAX(8, MIN(CGRectGetWidth(bounds) - CGRectGetWidth(self.panel.bounds) - 8,
                                    CGRectGetMinX(button.frame)));
        CGFloat panelY = CGRectGetMaxY(button.frame) + 8;
        if (panelY + CGRectGetHeight(self.panel.bounds) > CGRectGetHeight(bounds))
            panelY = CGRectGetMinY(button.frame) - CGRectGetHeight(self.panel.bounds) - 8;
        self.panel.frame = CGRectMake(panelX, MAX(8, panelY),
                                      CGRectGetWidth(self.panel.bounds), CGRectGetHeight(self.panel.bounds));
    }
    if (gesture.state == UIGestureRecognizerStateEnded) {
        [[NSUserDefaults standardUserDefaults] setObject:
            [NSString stringWithFormat:@"%.1f,%.1f", button.center.x, button.center.y]
            forKey:@"fuckos.spoofui.button.frame"];
        [[NSUserDefaults standardUserDefaults] synchronize];
    }
}
@end

// Constructor: создаём окно-оверлей и кнопку при старте + при каждом
// возврате приложения в активное состояние (сцена может появиться позже).
__attribute__((constructor))
static void spoof_ui_init(void) {
    @autoreleasepool {
        dispatch_async(dispatch_get_main_queue(), ^{
            [[NSNotificationCenter defaultCenter] addObserver:[SPUIFloatingControl shared]
                                                     selector:@selector(show)
                                                         name:UIApplicationDidBecomeActiveNotification
                                                       object:nil];
            [[SPUIFloatingControl shared] show];
        });
        // Сцена/окно Instagram могли появиться с задержкой.
        for (int i = 1; i <= 10; i++) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                         (int64_t)(i * 0.8 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                @autoreleasepool { [[SPUIFloatingControl shared] show]; }
            });
        }
    }
}
