#include "hook_libturingxq.h"
#include "../utils/log.h"
#include "../utils/diag.h"
#include <bytehook.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>

namespace hook_libturingxq {

/**
 * libturingxq.so 高度混淆，仅导出 JNI_OnLoad。
 * 策略：拦截网络发送函数，阻止风控数据上报。
 */

static bool contains_risk(const void* buf, size_t len) {
    if (!buf || len == 0) return false;
    const char* keywords[] = {
        "riskCheckWup", "DeviceTokenV3", "turingRiskDetect",
        "turingmfa", "risk_report", "RiskReport",
        // QSec_Channel reporter commands (Issue #2). The command name is embedded
        // in the request payload, so a payload keyword match drops reports even
        // when the Java ChannelProxyExt path is bypassed or obfuscated.
        "OidbSvcTrpcTcp.0x9c00_0", "OidbSvcTrpcTcp.0x9c01_0",
        "OidbSvcTrpcTcp.0x9c02_0", "OidbSvcTrpcTcp.0x9c0c_0",
        "OidbSvcTrpcTcp.0x9cdf_1",
        "QSec_Channel", "HighReliabilityReporter", "AsyncReporter",
        "trpc.gc_indust.device_report", nullptr
    };
    for (int i = 0; keywords[i]; i++) {
        if (memmem(buf, len, keywords[i], strlen(keywords[i]))) {
            diag_record("turing", "send blocked by keyword: %s", keywords[i]);
            LOGI("Blocked risk report: %s", keywords[i]);
            return true;
        }
    }
    return false;
}

// send 代理
static ssize_t fake_send(int sockfd, const void* buf, size_t len, int flags) {
    BYTEHOOK_STACK_SCOPE();

    if (contains_risk(buf, len)) {
        return (ssize_t)len; // 假装发送成功
    }
    return BYTEHOOK_CALL_PREV(fake_send, sockfd, buf, len, flags);
}

// sendto 代理
static ssize_t fake_sendto(int sockfd, const void* buf, size_t len, int flags,
                           const struct sockaddr* dest_addr, socklen_t addrlen) {
    BYTEHOOK_STACK_SCOPE();

    if (contains_risk(buf, len)) {
        return (ssize_t)len;
    }
    return BYTEHOOK_CALL_PREV(fake_sendto, sockfd, buf, len, flags, dest_addr, addrlen);
}

// sendmsg 代理：拦截 iovec 中的风控上报
static ssize_t fake_sendmsg(int sockfd, const struct msghdr* msg, int flags) {
    BYTEHOOK_STACK_SCOPE();

    if (msg && msg->msg_iov && msg->msg_iovlen > 0) {
        size_t total = 0;
        for (size_t i = 0; i < msg->msg_iovlen; i++) {
            const struct iovec* iov = &msg->msg_iov[i];
            total += iov->iov_len;
            if (contains_risk(iov->iov_base, iov->iov_len)) {
                return (ssize_t)total; // 假装发送成功
            }
        }
    }
    return BYTEHOOK_CALL_PREV(fake_sendmsg, sockfd, msg, flags);
}

void install_hooks() {
    LOGI("Installing libturingxq hooks (ByteHook)...");

    bytehook_hook_all(nullptr, "send", (void*)fake_send, nullptr, nullptr);
    bytehook_hook_all(nullptr, "sendto", (void*)fake_sendto, nullptr, nullptr);
    const char* targets[] = {
        "libfekit.so", "libturingxq.so", "libturingmfa.so",
        "libMSFKernel.so", "libQSec.so", nullptr
    };
    for (int i = 0; targets[i]; i++) {
        bytehook_hook_single(targets[i], nullptr, "sendmsg",
            (void*)fake_sendmsg, nullptr, nullptr);
    }

    LOGI("libturingxq hooks installed");
}

} // namespace hook_libturingxq
