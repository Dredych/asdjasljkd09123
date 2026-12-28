TARGET := iphone:clang:latest:15.0
ARCHS := arm64

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME := spoof_ui

spoof_ui_FILES := spoof_ui.m
spoof_ui_FRAMEWORKS := Foundation UIKit
spoof_ui_CFLAGS := -fobjc-arc -Wno-deprecated-declarations \
	-Wno-unused-variable -Wno-unused-function
spoof_ui_INSTALL_PATH := /usr/lib

include $(THEOS_MAKE_PATH)/library.mk
