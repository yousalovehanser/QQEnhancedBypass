#ifndef NATIVE_BYPASS_HOOK_LIBC_H
#define NATIVE_BYPASS_HOOK_LIBC_H

namespace hook_libc {

/**
 * Hook libc functions to intercept file I/O
 * - fopen: redirect /proc/self/maps and /proc/self/status
 * - readlink: hide /proc/self/exe path
 * - access: hide suspicious files
 */
void install_hooks();

/**
 * Configure the model identity returned by __system_property_get for
 * ro.product.model/brand/manufacturer/device. Call before install_hooks().
 */
void set_model_spoof(const char* model, const char* brand,
                     const char* manufacturer, const char* device,
                     bool enabled);

} // namespace hook_libc

#endif // NATIVE_BYPASS_HOOK_LIBC_H
