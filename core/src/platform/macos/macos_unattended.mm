#include "lighthop/platform.hpp"

#import <ApplicationServices/ApplicationServices.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <IOKit/pwr_mgt/IOPMLib.h>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstring>

namespace lighthop::platform {

namespace {

bool verify_macos_peer_uid(int fd, uid_t expected_uid) noexcept {
    uid_t euid = 0;
    gid_t egid = 0;
    if (::getpeereid(fd, &euid, &egid) != 0) {
        return false;
    }
    return euid == expected_uid;
}

class MacUnattendedCoordinator final : public IUnattendedCoordinator {
public:
    ~MacUnattendedCoordinator() override {
        (void)prevent_idle_sleep(false);
    }

    bool is_secure_desktop() const noexcept override { return false; }
    std::uint32_t desktop_generation() const noexcept override { return 1u; }

    PermissionDiagnostic diagnostics() const override {
        PermissionDiagnostic d{};
        d.screen_capture_ok = CGPreflightScreenCaptureAccess();
        d.accessibility_ok = AXIsProcessTrusted();
        d.filevault_prelogin_blocked = false;
        if (!d.screen_capture_ok || !d.accessibility_ok) {
            d.message = "Grant Screen Recording and Accessibility permissions for unattended macOS host";
        }
        return d;
    }

    lh_error_t prevent_idle_sleep(bool enable) override {
        if (enable) {
            if (assertion_id_ != kIOPMNullAssertionID) return LH_OK;
            const IOReturn r = IOPMAssertionCreateWithName(
                kIOPMAssertionTypePreventUserIdleSystemSleep,
                kIOPMAssertionLevelOn,
                CFSTR("Lighthop Active Remote Session"),
                &assertion_id_);
            return (r == kIOReturnSuccess) ? LH_OK : LH_ERR_IO;
        }
        if (assertion_id_ != kIOPMNullAssertionID) {
            (void)IOPMAssertionRelease(assertion_id_);
            assertion_id_ = kIOPMNullAssertionID;
        }
        return LH_OK;
    }

private:
    IOPMAssertionID assertion_id_ = kIOPMNullAssertionID;
};

}

bool macos_verify_agent_uds_peer(int fd, uid_t expected_uid) noexcept {
    return verify_macos_peer_uid(fd, expected_uid);
}

std::unique_ptr<IUnattendedCoordinator> create_platform_unattended_coordinator() {
    return std::make_unique<MacUnattendedCoordinator>();
}

}
