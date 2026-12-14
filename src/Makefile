TOP = ..

include $(TOP)/configure/CONFIG
-include $(wildcard $(TOP)/cfg/CONFIG*)

#+#+#+#+#+######################################
# src/Makefile
#
# This directory builds host-side executables:
#   - pvacms (CMS server)
#   - tools (eg. pvxcert)
#   - authenticators (e.g. authnstd)
#
# Nested organization (src path only):
#   TOP/Makefile
#     -> builds TOP/src/   (this file)
#
#   TOP/src/Makefile
#     -> sets up shared include paths / feature flags used by pvacms, authenticators and tools
#     -> includes Makefile fragments which define concrete targets
#
#   TOP/src/pvacms/Makefile
#     -> Makefile fragment (inherits vars/flags from TOP/src/Makefile)
#     -> defines PROD += pvacms and pvacms_* settings
#
#   TOP/src/storage/Makefile
#     -> Makefile fragment (inherits vars/flags from TOP/src/Makefile)
#     -> includes TOP/src/storage/<provider>/Makefile, named by PVXS_CMS_STORAGE,
#        which lists the storage provider sources and system libraries for pvacms
#
#   TOP/src/authn/Makefile
#     -> Makefile fragment (inherits vars/flags from TOP/src/Makefile)
#     -> aggregates tool fragments under TOP/src/authn/<authenticator>/Makefile
#     -> plugin architecture adds sources to pvacms_SRCS, and pvacms_LIBS,
#        to implement the selected authenticator's verify methods inside pvacms
#
#   TOP/src/tools/Makefile
#     -> Makefile fragment (inherits vars/flags from TOP/src/Makefile)
#     -> aggregates tool fragments under TOP/src/tools/<tool>/Makefile
#
# Note: pvacms/tools pull shared implementation sources from TOP/src/common/
# and some config/authn sources from TOP/certs/.
#
#----------------------------------------
#  ADD MACRO DEFINITIONS AFTER THIS LINE
#=============================

include $(TOP)/configure/CONFIG_PVACMS_VERSION

# Note: do not name this COMMON_DIR — EPICS reserves COMMON_DIR for the per-arch
# generated-header dir (../O.Common), which the GENVERSION rule below writes into.
CMS_COMMON_DIR = $(TOP)/src/common
AUTHN_DIR      = $(TOP)/src/authn
AUTHN_STD_DIR  = $(AUTHN_DIR)/std
CLI11_BUNDLE   = $(TOP)/bundle/CLI11

PVACMS_DIR     = $(TOP)/src/pvacms
STORAGE_DIR    = $(TOP)/src/storage
TOOLS_DIR      = $(TOP)/src/tools

# Backwards-compat for existing authn Makefile fragments
AUTHN = $(AUTHN_DIR)

USR_CPPFLAGS += -I$(CMS_COMMON_DIR)
USR_CPPFLAGS += -I$(AUTHN_DIR)
USR_CPPFLAGS += -I$(AUTHN_STD_DIR)
USR_CPPFLAGS += -I$(CLI11_BUNDLE)/include
USR_CPPFLAGS += -I$(PVACMS_DIR)
USR_CPPFLAGS += -I$(STORAGE_DIR)

# Generate a VCS revision header (pvxscmsVCS.h) from git describe, mirroring pvxs.
# Written to $(COMMON_DIR) (../O.Common), which is on the default include path.
GENVERSION      = pvxscmsVCS.h
GENVERSIONMACRO = PVXS_CMS_VCS_VERSION

# Source search path for pvacms and its shared sources
SRC_DIRS += $(CMS_COMMON_DIR)
SRC_DIRS += $(AUTHN_DIR)
SRC_DIRS += $(STORAGE_DIR)

# PVXS_ENABLE_PVACMS: gate CMS-server build + storage provider dependency.
# Default YES; set to NO in EXTRA or CONFIG_SITE.local to disable.
# Default to NO for cross-compilation (sqlite/krb/ldap often unavailable)
ifeq ($(BUILD_CLASS),CROSS)
PVXS_ENABLE_PVACMS ?= NO
else
PVXS_ENABLE_PVACMS ?= YES
endif
PVXS_ENABLE_PVACMS_YES = -DPVXS_ENABLE_PVACMS
USR_CPPFLAGS += $(PVXS_ENABLE_PVACMS_$(PVXS_ENABLE_PVACMS))
USR_CPPFLAGS += -DPVXS_ENABLE_EXPERT_API

# SSL key log file support (debugging aid)
PVXS_ENABLE_SSLKEYLOGFILE ?= YES
PVXS_ENABLE_SSLKEYLOGFILE_YES = -DPVXS_ENABLE_SSLKEYLOGFILE
USR_CPPFLAGS += $(PVXS_ENABLE_SSLKEYLOGFILE_$(PVXS_ENABLE_SSLKEYLOGFILE))

ifdef T_A
ifneq ($(CONFIG_LOADED),YES)
$(warning Toolchain inspection failed $(MAKEFILE_LIST))
endif
endif

ifdef BASE_3_15
ifeq ($(GNUISH),YES)
USR_CFLAGS += -fvisibility=hidden
USR_CXXFLAGS += -fvisibility=hidden -fvisibility-inlines-hidden
endif
endif

# Include pvacms + authenticator targets only when CMS is enabled
ifeq ($(PVXS_ENABLE_PVACMS),YES)
# Certificate storage provider (Makefile fragment)
include $(STORAGE_DIR)/Makefile

include $(PVACMS_DIR)/Makefile

# Authenticators (Makefile fragment)
include $(AUTHN_DIR)/Makefile
endif

# Host tools (Makefile fragments)
include $(TOOLS_DIR)/Makefile
#===========================

include $(TOP)/configure/RULES
-include $(wildcard $(TOP)/cfg/RULES*)
#----------------------------------------

# Force the VCS header to be generated before cmsversion.cpp is scanned/compiled
# (it is the only source that includes pvxscmsVCS.h). Mirrors pvxs/src/Makefile.
cmsversion$(DEP): $(COMMON_DIR)/$(GENVERSION)

ifndef GENVERSIONHEADER
$(COMMON_DIR)/$(GENVERSION):
	echo "/* genVersionHeader.pl missing */" > $@
endif
#  ADD RULES AFTER THIS LINE
