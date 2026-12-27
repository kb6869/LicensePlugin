#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonHMAC.h>
#import <CommonCrypto/CommonDigest.h>
#import <string.h>

#define SECRET_KEY @"XHEYE_WATERMARK_2026_SECRET_KEY"
#define CARD_PREFIX @"XC"
#define CARD_DURATION_SECONDS (30 * 24 * 3600)
#define ACTIVATED_KEY @"LicensePlugin_Activated"
#define ACTIVATION_TIME_KEY @"LicensePlugin_ActivationTime"
#define MACHINE_CODE_KEY @"LicensePlugin_MachineCode"

static UIWindow *gAuthWindow = nil;
static dispatch_source_t gGuardTimer = nil;

static BOOL isActivatedValid(void) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    BOOL act = [ud boolForKey:ACTIVATED_KEY];
    if (!act) return NO;
    double ts = [ud doubleForKey:ACTIVATION_TIME_KEY];
    if (ts <= 0) return NO;
    double now = [[NSDate date] timeIntervalSince1970];
    if (now - ts > CARD_DURATION_SECONDS) {
        [ud setBool:NO forKey:ACTIVATED_KEY];
        [ud synchronize];
        return NO;
    }
    return YES;
}

static NSString *hmacSha256(NSString *key, NSString *data) {
    const char *cKey = [key UTF8String];
    const char *cData = [data UTF8String];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CCHmac(kCCHmacAlgSHA256, cKey, strlen(cKey), cData, strlen(cData), digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static NSString *getMachineCode(void) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSString *mc = [ud stringForKey:MACHINE_CODE_KEY];
    if (!mc) mc = [ud stringForKey:@"LicensePluginMachineCode"];
    if (!mc) mc = [ud stringForKey:@"LicensePlugin_MachineCode"];
    if (!mc || mc.length == 0) {
        NSString *u1 = [[NSUUID UUID].UUIDString uppercaseString];
        NSString *u2 = [[NSUUID UUID].UUIDString stringByReplacingOccurrencesOfString:@"-" withString:@""];
        mc = [NSString stringWithFormat:@"%@-%@", u1, [u2 substringToIndex:8]];
        [ud setObject:mc forKey:MACHINE_CODE_KEY];
        [ud setObject:mc forKey:@"LicensePluginMachineCode"];
        [ud setObject:mc forKey:@"LicensePlugin_MachineCode"];
        [ud synchronize];
    }
    return mc;
}

static BOOL checkCard(NSString *machineCode, NSString *input) {
    NSString *clean = [[input uppercaseString] stringByReplacingOccurrencesOfString:@"-" withString:@""];
    clean = [clean stringByReplacingOccurrencesOfString:@" " withString:@""];
    if (clean.length != 16) return NO;
    if (![clean hasPrefix:CARD_PREFIX]) return NO;

    NSString *hmacInput = [clean substringToIndex:12];
    NSString *checkPart = [clean substringFromIndex:12];
    NSString *hmacKey = [NSString stringWithFormat:@"%@|%@", SECRET_KEY, machineCode];
    NSString *calc = [[hmacSha256(hmacKey, hmacInput) uppercaseString] substringToIndex:4];
    return [calc isEqualToString:checkPart];
}

@interface ForceAuthVC : UIViewController <UITextFieldDelegate>
@property (nonatomic, strong) NSString *machineCode;
@property (nonatomic, strong) UILabel *codeLabel;
@property (nonatomic, strong) UITextField *inputField;
@property (nonatomic, strong) UILabel *statusLabel;
@end

@implementation ForceAuthVC

- (BOOL)prefersStatusBarHidden { return YES; }
- (UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }
- (BOOL)prefersHomeIndicatorAutoHidden { return YES; }
- (BOOL)shouldAutorotate { return YES; }
- (UIInterfaceOrientationMask)supportedInterfaceOrientations { return UIInterfaceOrientationMaskAll; }

- (void)viewDidLoad {
    [super viewDidLoad];
    self.modalPresentationStyle = UIModalPresentationFullScreen;
    self.view.backgroundColor = [UIColor colorWithRed:0.07 green:0.07 blue:0.09 alpha:1.0];

    self.machineCode = getMachineCode();

    UILabel *title = [[UILabel alloc] init];
    title.text = @"机器码:";
    title.textColor = [UIColor whiteColor];
    title.font = [UIFont boldSystemFontOfSize:20];
    title.textAlignment = NSTextAlignmentCenter;
    title.tag = 101;
    [self.view addSubview:title];

    self.codeLabel = [[UILabel alloc] init];
    self.codeLabel.text = self.machineCode;
    self.codeLabel.textColor = [UIColor yellowColor];
    self.codeLabel.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightMedium];
    self.codeLabel.textAlignment = NSTextAlignmentCenter;
    self.codeLabel.numberOfLines = 0;
    self.codeLabel.tag = 102;
    [self.view addSubview:self.codeLabel];

    UIButton *copyBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [copyBtn setTitle:@"📋 一键复制机器码" forState:UIControlStateNormal];
    copyBtn.backgroundColor = [UIColor colorWithRed:0.25 green:0.55 blue:0.95 alpha:1.0];
    [copyBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    copyBtn.titleLabel.font = [UIFont boldSystemFontOfSize:16];
    copyBtn.layer.cornerRadius = 8;
    copyBtn.tag = 103;
    [copyBtn addTarget:self action:@selector(copyCode) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:copyBtn];

    self.inputField = [[UITextField alloc] init];
    self.inputField.placeholder = @"输入卡密 (XXXX-XXXX-XXXX-XXXX)";
    self.inputField.backgroundColor = [UIColor whiteColor];
    self.inputField.textColor = [UIColor blackColor];
    self.inputField.font = [UIFont systemFontOfSize:16];
    self.inputField.layer.cornerRadius = 8;
    self.inputField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
    self.inputField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.inputField.clearButtonMode = UITextFieldViewModeWhileEditing;
    self.inputField.returnKeyType = UIReturnKeyDone;
    self.inputField.delegate = self;
    self.inputField.tag = 104;
    [self.view addSubview:self.inputField];

    UIButton *actBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [actBtn setTitle:@"激 活" forState:UIControlStateNormal];
    actBtn.backgroundColor = [UIColor colorWithRed:0.25 green:0.55 blue:0.95 alpha:1.0];
    [actBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    actBtn.titleLabel.font = [UIFont boldSystemFontOfSize:18];
    actBtn.layer.cornerRadius = 8;
    actBtn.tag = 105;
    [actBtn addTarget:self action:@selector(doActivate) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:actBtn];

    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.textColor = [UIColor greenColor];
    self.statusLabel.font = [UIFont systemFontOfSize:14];
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    self.statusLabel.tag = 106;
    [self.view addSubview:self.statusLabel];

    [self copyCode];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGFloat w = self.view.bounds.size.width;
    CGFloat h = self.view.bounds.size.height;
    CGFloat pad = 20;
    CGFloat contentW = MIN(w - pad * 2, 460);
    CGFloat x = (w - contentW) / 2;

    CGFloat y = h * 0.18;
    UIView *v = [self.view viewWithTag:101];
    v.frame = CGRectMake(x, y, contentW, 28);
    y += 36;

    self.codeLabel.frame = CGRectMake(x, y, contentW, 50);
    y += 58;

    UIButton *copyBtn = [self.view viewWithTag:103];
    copyBtn.frame = CGRectMake(x, y, contentW, 44);
    y += 58;

    self.inputField.frame = CGRectMake(x, y, contentW, 46);
    y += 58;

    UIButton *actBtn = [self.view viewWithTag:105];
    actBtn.frame = CGRectMake(x, y, contentW, 48);
    y += 58;

    self.statusLabel.frame = CGRectMake(x, y, contentW, 30);
}

- (void)copyCode {
    UIPasteboard.generalPasteboard.string = self.machineCode;
    self.statusLabel.textColor = [UIColor greenColor];
    self.statusLabel.text = @"✓ 机器码已复制到剪贴板";
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    [self doActivate];
    return YES;
}

- (void)doActivate {
    NSString *input = self.inputField.text ?: @"";
    if (checkCard(self.machineCode, input)) {
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        [ud setBool:YES forKey:ACTIVATED_KEY];
        [ud setDouble:[[NSDate date] timeIntervalSince1970] forKey:ACTIVATION_TIME_KEY];
        [ud synchronize];
        [self.view endEditing:YES];
        [self hideAuthWindow];
    } else {
        self.statusLabel.textColor = [UIColor redColor];
        self.statusLabel.text = @"卡密无效，请检查后重试";
    }
}

- (void)hideAuthWindow {
    if (gAuthWindow) {
        gAuthWindow.hidden = YES;
        gAuthWindow.windowLevel = UIWindowLevelNormal - 1;
        for (UIWindow *w in UIApplication.sharedApplication.windows) {
            if (w != gAuthWindow) {
                [w makeKeyAndVisible];
                break;
            }
        }
    }
}

@end

static void showAuthWindow(void) {
    if (isActivatedValid()) return;
    if (!UIApplication.sharedApplication) return;

    dispatch_async(dispatch_get_main_queue(), ^{
        if (isActivatedValid()) return;
        if (gAuthWindow && !gAuthWindow.hidden) {
            gAuthWindow.windowLevel = UIWindowLevelAlert + 1000;
            return;
        }

        if (gAuthWindow == nil) {
            UIWindow *win = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
            win.windowLevel = UIWindowLevelAlert + 1000;
            win.backgroundColor = [UIColor blackColor];

            ForceAuthVC *vc = [[ForceAuthVC alloc] init];
            vc.modalPresentationStyle = UIModalPresentationFullScreen;
            win.rootViewController = vc;

            if (@available(iOS 13.0, *)) {
                for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
                    if ([scene isKindOfClass:[UIWindowScene class]]) {
                        win.windowScene = (UIWindowScene *)scene;
                        break;
                    }
                }
                if (!win.windowScene) {
                    for (UIWindow *w in UIApplication.sharedApplication.windows) {
                        if (w.windowScene) {
                            win.windowScene = w.windowScene;
                            break;
                        }
                    }
                }
            }
            gAuthWindow = win;
        }

        gAuthWindow.hidden = NO;
        gAuthWindow.windowLevel = UIWindowLevelAlert + 1000;
        [gAuthWindow makeKeyAndVisible];
    });
}

__attribute__((constructor)) static void pluginInit(void) {
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidFinishLaunchingNotification
                                                      object:nil
                                                       queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification *note) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            showAuthWindow();
        });
    }];

    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                      object:nil
                                                       queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification *note) {
        if (!isActivatedValid()) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                showAuthWindow();
            });
        }
    }];

    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationWillEnterForegroundNotification
                                                      object:nil
                                                       queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification *note) {
        if (!isActivatedValid()) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                showAuthWindow();
            });
        }
    }];

    if (gGuardTimer == nil) {
        gGuardTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0));
        dispatch_source_set_timer(gGuardTimer, dispatch_time(DISPATCH_TIME_NOW, 0), 800 * NSEC_PER_MSEC, 100 * NSEC_PER_MSEC);
        dispatch_source_set_event_handler(gGuardTimer, ^{
            if (!isActivatedValid()) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (!gAuthWindow || gAuthWindow.hidden) {
                        showAuthWindow();
                    } else {
                        gAuthWindow.windowLevel = UIWindowLevelAlert + 1000;
                    }
                });
            }
        });
        dispatch_resume(gGuardTimer);
    }
}
