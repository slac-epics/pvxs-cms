########################################################################
# src/storage/Makefile
#
# Makefile fragment included by TOP/src/Makefile and TOP/test/Makefile.
#
# Compiles in the certificate storage provider that PVXS_CMS_STORAGE names.
# Each provider lives in src/storage/<provider>/ and has its own Makefile
# fragment which:
#   - adds its folder to USR_VPATH, not SRC_DIRS, so make finds its sources
#     without putting the folder on the service include path
#   - defines STORAGE_PROVIDER_SRCS, the sources implementing certstorage.h
#   - defines STORAGE_PROVIDER_SYS_LIBS, the system libraries they need
#
# Notes:
#   - Do NOT include configure/CONFIG or configure/RULES here.
#   - Service code includes only certstorage.h.
########################################################################

STORAGE_PROVIDERS := $(notdir $(patsubst %/Makefile,%,$(wildcard $(STORAGE_DIR)/*/Makefile)))

ifneq ($(words $(PVXS_CMS_STORAGE)),1)
$(error PVXS_CMS_STORAGE must name one storage provider: $(STORAGE_PROVIDERS))
endif
ifeq ($(filter $(PVXS_CMS_STORAGE),$(STORAGE_PROVIDERS)),)
$(error PVXS_CMS_STORAGE=$(PVXS_CMS_STORAGE) is not a storage provider: $(STORAGE_PROVIDERS))
endif

STORAGE_PROVIDER_DIR = $(STORAGE_DIR)/$(PVXS_CMS_STORAGE)

include $(STORAGE_PROVIDER_DIR)/Makefile
