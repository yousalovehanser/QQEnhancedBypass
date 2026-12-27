#ifndef NATIVE_BYPASS_HOOK_DEEP_NATIVE_H
#define NATIVE_BYPASS_HOOK_DEEP_NATIVE_H

namespace hook_deep_native {

// 1.0.44: inline patches for native checks that ByteHook PLT hooks cannot reach:
// - libmsfbootV2.so CMSFJavaUtil::IsSignatureValid -> true
// - libMSFKernel.so HandleAppSignature invalid branch -> skip
// - libturingxq.so ART reflection check -> true; sensor collector -> skip
// Runs a lightweight poller so libraries loaded later in sub-processes are patched too.
void install_hooks();

} // namespace hook_deep_native

#endif // NATIVE_BYPASS_HOOK_DEEP_NATIVE_H
