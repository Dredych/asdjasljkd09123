TARGET := iphone:clang:latest:15.0
ARCHS := arm64

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME := spoof

FUCKOS_PROFILE_COMMAND_SECRET ?= fuckos-profile-local-v1

spoof_FILES := spoof.m
spoof_FRAMEWORKS := Foundation UIKit
spoof_CFLAGS := -fobjc-arc -Wno-deprecated-declarations \
	-Wno-unused-variable -Wno-unused-function \
	-DFUCKOS_PROFILE_COMMAND_SECRET='@"$(FUCKOS_PROFILE_COMMAND_SECRET)"'
spoof_INSTALL_PATH := /usr/lib

include $(THEOS_MAKE_PATH)/library.mk
