TARGET := iphone:clang:latest:17.0
ARCHS = arm64
INSTALL_TARGET_PROCESSES = "NBA 2K27 Arcade Edition"

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = NBAGC
NBAGC_FILES = NBAGC.m
NBAGC_CFLAGS = -fobjc-arc
NBAGC_FRAMEWORKS = Foundation UIKit GameKit

include $(THEOS_MAKE_PATH)/tweak.mk
