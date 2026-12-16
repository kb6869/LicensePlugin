//
//  LicensePlugin.m
//  本地卡密验证插件 - 不连服务器，纯本地验证
//  功能：机器码绑定 + 卡密激活 + 有效期检查
//

#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonHMAC.h>

// ============ 配置 ============
#define SECRET_KEY @"XHEYE_WATERMARK_2026_SECRET_KEY"  // 与卡密生成器一致
#define CARD_DURATION_SECONDS (30 * 24 * 3600)  // 默认30天有效期
#define STANDARD_USERDEFAULTS_KEY @"LicensePlugin_Activation"
#define MACHINE_CODE_KEY @"LicensePlugin_MachineCode"

// ============ HMAC 工具 ============
static NSString* hmac_sha256(NSString* key, NSString* data) {
    const char* cKey = [key UTF8String];
    const char* cData = [data UTF8String];
    unsigned char cHMAC[CC_SHA256_DIGEST_LENGTH];
    CCHmac(kCCHmacAlgSHA256, cKey, strlen(cKey), cData, strlen(cData), cHMAC);
    NSMutableString* result = [NSMutableString string];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [result appendFormat:@"%02x", cHMAC[i]];
    }
    return result;
}

// ============ 机器码获取 ============
static NSString* getMachineCode() {
    // 读 NSUserDefaults (已存的机器码)
    NSUserDefaults* defaults = [NSUserDefaults standardUserDefaults];
    NSString* saved = [defaults stringForKey:MACHINE_CODE_KEY];
    if (saved && saved.length > 0) {
        return saved;
    }
    // 生成新机器码 (identifierForVendor + 随机)
    NSString* idfv = [[UIDevice currentDevice] identifierForVendor].UUIDString;
    NSString* random = [[NSUUID UUID].UUIDString substringToIndex:8];
    NSString* machineCode = [NSString stringWithFormat:@"%@-%@", idfv, random];
    [defaults setObject:machineCode forKey:MACHINE_CODE_KEY];
    [defaults synchronize];
    return machineCode;
}

// ============ 卡密验证 ============
// 卡密格式: XXXX-XXXX-XXXX-XXXX (16位)
// 验证逻辑: 卡密前12位 + 机器码 → HMAC → 取前4位 = 校验位
static BOOL verifyCard(NSString* card, NSString* machineCode) {
    NSString* raw = [card stringByReplacingOccurrencesOfString:@"-" withString:@""];
    if (raw.length != 16) return NO;

    NSString* prefix = [raw substringToIndex:2];  // XC
    NSString* randomPart = [raw substringWithRange:NSMakeRange(2, 10)];
    NSString* check = [raw substringFromIndex:12];  // 4位校验

    if (![prefix isEqualToString:@"XC"]) return NO;

    // 计算期望校验码 = HMAC(SECRET_KEY + 机器码, 前缀+随机)
    NSString* hmacInput = [NSString stringWithFormat:@"%@%@", prefix, randomPart];
    NSString* hmacKey = [NSString stringWithFormat:@"%@|%@", SECRET_KEY, machineCode];
    NSString* expected = [[hmac_sha256(hmacKey, hmacInput) uppercaseString] substringToIndex:4];

    return [check isEqualToString:expected];
}

// ============ 激活状态管理 ============
static NSDictionary* getActivationInfo() {
    NSUserDefaults* defaults = [NSUserDefaults standardUserDefaults];
    return [defaults dictionaryForKey:STANDARD_USERDEFAULTS_KEY];
}

static BOOL isActivated() {
    NSDictionary* info = getActivationInfo();
    if (!info) return NO;

    NSNumber* activateTime = info[@"activate_time"];
    NSNumber* duration = info[@"duration"];

    if (!activateTime || !duration) return NO;

    NSTimeInterval now = [[NSDate date] timeIntervalSince1970];
    NSTimeInterval expireTime = activateTime.doubleValue + duration.doubleValue;

    return now < expireTime;
}

static void saveActivation(NSString* card, NSTimeInterval duration) {
    NSUserDefaults* defaults = [NSUserDefaults standardUserDefaults];
    NSDictionary* info = @{
        @"card": card,
        @"activate_time": @([[NSDate date] timeIntervalSince1970]),
        @"duration": @(duration)
    };
    [defaults setObject:info forKey:STANDARD_USERDEFAULTS_KEY];
    [defaults synchronize];
}

// ============ 弹窗 UI ============
@interface LicenseViewController : UIViewController <UITextFieldDelegate>
@property (nonatomic, strong) UILabel* machineCodeLabel;
@property (nonatomic, strong) UITextField* cardField;
@property (nonatomic, strong) UILabel* statusLabel;
@end

@implementation LicenseViewController

- (void)viewDidLoad {
    [super viewDidLoad];

    self.view.backgroundColor = [UIColor colorWithWhite:0 alpha:0.85];

    // 机器码显示
    self.machineCodeLabel = [[UILabel alloc] initWithFrame:CGRectMake(20, 100, self.view.bounds.size.width - 40, 60)];
    self.machineCodeLabel.text = [NSString stringWithFormat:@"机器码:\n%@", getMachineCode()];
    self.machineCodeLabel.textColor = [UIColor whiteColor];
    self.machineCodeLabel.numberOfLines = 2;
    self.machineCodeLabel.font = [UIFont systemFontOfSize:12];
    self.machineCodeLabel.textAlignment = NSTextAlignmentCenter;
    [self.view addSubview:self.machineCodeLabel];

    // 卡密输入框
    self.cardField = [[UITextField alloc] initWithFrame:CGRectMake(30, 180, self.view.bounds.size.width - 60, 44)];
    self.cardField.placeholder = @"输入卡密 (XXXX-XXXX-XXXX-XXXX)";
    self.cardField.borderStyle = UITextBorderStyleRoundedRect;
    self.cardField.textColor = [UIColor blackColor];
    self.cardField.backgroundColor = [UIColor whiteColor];
    self.cardField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
    self.cardField.delegate = self;
    [self.view addSubview:self.cardField];

    // 激活按钮
    UIButton* activateBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    activateBtn.frame = CGRectMake(30, 240, self.view.bounds.size.width - 60, 44);
    [activateBtn setTitle:@"激 活" forState:UIControlStateNormal];
    [activateBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    activateBtn.titleLabel.font = [UIFont boldSystemFontOfSize:16];
    activateBtn.backgroundColor = [UIColor colorWithRed:0.2 green:0.6 blue:1.0 alpha:1.0];
    activateBtn.layer.cornerRadius = 8;
    [activateBtn addTarget:self action:@selector(activateTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:activateBtn];

    // 状态标签
    self.statusLabel = [[UILabel alloc] initWithFrame:CGRectMake(20, 300, self.view.bounds.size.width - 40, 30)];
    self.statusLabel.text = @"";
    self.statusLabel.textColor = [UIColor yellowColor];
    self.statusLabel.font = [UIFont systemFontOfSize:14];
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    [self.view addSubview:self.statusLabel];
}

- (void)activateTapped {
    NSString* card = self.cardField.text;
    if (card.length == 0) {
        self.statusLabel.text = @"请输入卡密";
        return;
    }

    NSString* machineCode = getMachineCode();
    BOOL valid = verifyCard(card, machineCode);

    if (valid) {
        saveActivation(card, CARD_DURATION_SECONDS);
        self.statusLabel.text = @"✓ 激活成功！3秒后关闭...";
        self.statusLabel.textColor = [UIColor greenColor];

        // 3秒后关闭弹窗
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            [self dismissViewControllerAnimated:YES completion:nil];
        });
    } else {
        self.statusLabel.text = @"✗ 卡密无效或机器码不匹配";
        self.statusLabel.textColor = [UIColor redColor];
    }
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    return YES;
}

@end

// ============ 插件入口 ============
@interface LicensePlugin : NSObject
@end

@implementation LicensePlugin

+ (void)load {
    // 延迟5秒执行 (给TG插件留时间先初始化)
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        [self checkActivation];
    });
}

+ (void)checkActivation {
    if (isActivated()) {
        NSLog(@"[LicensePlugin] 已激活，无需弹窗");
        return;
    }

    NSLog(@"[LicensePlugin] 未激活或已过期，弹出激活窗");

    // 找到 keyWindow
    UIWindow* keyWindow = nil;
    for (UIWindow* window in [UIApplication sharedApplication].windows) {
        if (window.isKeyWindow) {
            keyWindow = window;
            break;
        }
    }
    if (!keyWindow) {
        keyWindow = [[UIApplication sharedApplication].windows firstObject];
    }

    if (!keyWindow) {
        NSLog(@"[LicensePlugin] 找不到 keyWindow");
        return;
    }

    // 弹出激活窗口
    LicenseViewController* vc = [[LicenseViewController alloc] init];
    vc.modalPresentationStyle = UIModalPresentationFullScreen;

    UIViewController* rootVC = keyWindow.rootViewController;
    while (rootVC.presentedViewController) {
        rootVC = rootVC.presentedViewController;
    }

    [rootVC presentViewController:vc animated:YES completion:nil];
}

@end
