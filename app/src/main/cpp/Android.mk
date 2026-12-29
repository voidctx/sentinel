LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := sentinel_native
LOCAL_SRC_FILES := sentinel_jni.c
LOCAL_C_INCLUDES := $(LOCAL_PATH)/ebpf
LOCAL_CFLAGS := -Wall -Wextra -Werror -O2 -fvisibility=hidden
LOCAL_LDLIBS := -llog -lz
include $(BUILD_SHARED_LIBRARY)
