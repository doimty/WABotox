TARGET := iphone:clang:16.5:15.0
ARCHS = arm64 arm64e
INSTALL_TARGET_PROCESSES = WhatsApp WhatsAppSMB

# Reported OS. Override on the command line, e.g.
#   make package WAB_VERSION=27.3 WAB_BUILD=<build> WAB_DARWIN=27.3.0
WAB_VERSION ?= 27.2.1
WAB_BUILD ?= 24B156
WAB_DARWIN ?= 27.2.0
WAB_CFNETWORK ?= 3896.200.52

# Highest iOS version Swift `#available` / dyld availability checks are allowed to see.
# Only raise this if WhatsApp's gate asks for a newer minor (e.g. 16.4). Going too high
# lets the app take code paths whose APIs do not exist on the real OS.
WAB_AVAIL_CAP_MAJOR ?= 15
WAB_AVAIL_CAP_MINOR ?= 5

# 1 = write <app container>/Library/Caches/WABotox.log (debugging only).
WAB_DEBUG ?= 0
# 1 = iOS 26+ version questions get the real answer (diagnostic).
WAB_UI_CAP_26 ?= 0

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = WABotox
WABotox_FILES = Tweak.x
WABotox_FRAMEWORKS = Foundation UIKit CoreFoundation
WABotox_CFLAGS = -fobjc-arc -Os \
	-DWAB_VERSION='"$(WAB_VERSION)"' -DWAB_BUILD='"$(WAB_BUILD)"' -DWAB_DARWIN='"$(WAB_DARWIN)"' \
	-DWAB_CFNETWORK='"$(WAB_CFNETWORK)"' \
	-DWAB_AVAIL_CAP_MAJOR=$(WAB_AVAIL_CAP_MAJOR) -DWAB_AVAIL_CAP_MINOR=$(WAB_AVAIL_CAP_MINOR) -DWAB_DEBUG=$(WAB_DEBUG) -DWAB_UI_CAP_26=$(WAB_UI_CAP_26)

include $(THEOS_MAKE_PATH)/tweak.mk
