# Makefile - 编译 iOS dylib
# 在 Mac 上执行: make

TARGET = LicensePlugin.dylib
SOURCE = LicensePlugin.m
SDK = $(xcrun --sdk iphoneos --show-sdk-path)
ARCH = arm64

CFLAGS = -arch $(ARCH) \
         -isysroot $(SDK) \
         -framework UIKit \
         -framework Foundation \
         -framework CoreGraphics \
         -dynamiclib \
         -fobjc-arc \
         -O2 \
         -install_name @executable_path/Frameworks/$(TARGET) \
         -current_version 1.0 \
         -compatibility_version 1.0

all: $(TARGET)

$(TARGET): $(SOURCE)
	clang $(CFLAGS) -o $(TARGET) $(SOURCE)
	@echo "=== 编译完成: $(TARGET) ==="
	@lipo -info $(TARGET)
	@otool -L $(TARGET)

clean:
	rm -f $(TARGET)

.PHONY: all clean
