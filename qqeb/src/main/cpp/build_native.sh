#!/bin/bash
# 交叉编译 qqeb native hook（不需要 Android NDK）
# 依赖：zig 0.12+、JDK 21 include 头文件（jni.h）
set -e
cd "$(dirname "$0")"
ZIG="${ZIG:-zig}"
JDK_INC="${JDK_INC:-/home/user/toolchain/jdk-21.0.13.1+2/include}"

STUB_DIR="$(mktemp -d)"
trap 'rm -rf "$STUB_DIR"' EXIT
: > "$STUB_DIR/stdio.h"

# Android bionic 里 dl_iterate_phdr 由 libdl.so 导出，符号版本为 LIBC
# （NDK 产物表现为 NEEDED libdl.so + UND dl_iterate_phdr@LIBC）。
# 之前误链接到 libc.so，运行时会因找不到 dl_iterate_phdr 直接加载失败。
cat > "$STUB_DIR/libdl.c" <<'STUBC'
int dl_iterate_phdr(void* cb, void* data) { (void)cb; (void)data; return 0; }
STUBC
cat > "$STUB_DIR/libdl.map" <<'STUBMAP'
LIBC {
  global:
    dl_iterate_phdr;
  local:
    *;
};
STUBMAP
"$ZIG" cc -target aarch64-linux-musl -nostdlib -fPIC -shared \
  -Wl,-soname,libdl.so -Wl,--version-script,"$STUB_DIR/libdl.map" -Wl,--hash-style=both \
  "$STUB_DIR/libdl.c" -o "$STUB_DIR/libdl.so"

"$ZIG" cc -target aarch64-linux-musl -nostdlib -fPIC -shared -s \
  -ffreestanding -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables \
  -I"$STUB_DIR" -I"$JDK_INC" -I"$JDK_INC/linux" \
  -L"$STUB_DIR" -Wl,--no-as-needed -l:libdl.so \
  -Wl,-soname,libqqeb-native.so -Wl,--hash-style=both \
  qqeb_hook.c -o ../jniLibs/arm64-v8a/libqqeb-native.so
echo "built ../jniLibs/arm64-v8a/libqqeb-native.so"
