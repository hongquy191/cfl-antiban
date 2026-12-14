TARGET := iphone:clang:latest:15.0
ARCHS := arm64
DEBUG := 0
FINALPACKAGE := 1

include $(THEOS)/makefiles/common.mk

TWEAK_NAME := CFLAntiBan
CFLAntiBan_FILES := Tweak.xm
CFLAntiBan_CFLAGS := -fobjc-arc -O2 -Wall
CFLAntiBan_FRAMEWORKS := Foundation UIKit AdSupport Security Orion
CFLAntiBan_FRAMEWORK_PATHS := $(THEOS)/vendor/lib
CFLAntiBan_LDFLAGS := -Wl,-undefined,dynamic_lookup -Wl,-dead_strip

include $(THEOS_MAKE_PATH)/tweak.mk
