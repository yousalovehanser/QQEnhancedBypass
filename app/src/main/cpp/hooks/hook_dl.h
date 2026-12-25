#ifndef NATIVE_BYPASS_HOOK_DL_H
#define NATIVE_BYPASS_HOOK_DL_H

namespace hook_dl {

// Hook dl_iterate_phdr inside QQ's native detector libraries so loaded
// module / LSPatch libraries are not enumerated through the link_map list.
void install_hooks();

} // namespace hook_dl

#endif // NATIVE_BYPASS_HOOK_DL_H