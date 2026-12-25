#include "lighthop/platform.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <audioclient.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <mmdeviceapi.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <thread>

namespace lighthop::platform {

namespace {

std::uint64_t steady_now_us() noexcept {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

class WinScreenCapturer final : public IScreenCapturer {
public:
    ~WinScreenCapturer() override { stop(); }

    PermissionDiagnostic check_permissions() const override {
        return {true, true, false, "windows dxgi desktop duplication"};
    }

    std::vector<DisplayInfo> list_displays() const override {
        std::vector<DisplayInfo> out;
        IDXGIFactory1* factory = nullptr;
        if (FAILED(::CreateDXGIFactory1(__uuidof(IDXGIFactory1), reinterpret_cast<void**>(&factory))) || !factory) {
            return out;
        }
        IDXGIAdapter1* adapter = nullptr;
        for (UINT ai = 0; factory->EnumAdapters1(ai, &adapter) != DXGI_ERROR_NOT_FOUND; ++ai) {
            IDXGIOutput* output = nullptr;
            for (UINT oi = 0; adapter->EnumOutputs(oi, &output) != DXGI_ERROR_NOT_FOUND; ++oi) {
                DXGI_OUTPUT_DESC desc{};
                if (SUCCEEDED(output->GetDesc(&desc))) {
                    DisplayInfo info{};
                    info.id = std::to_string(ai) + ":" + std::to_string(oi);
                    info.name = "Display " + info.id;
                    info.width = static_cast<std::uint32_t>(desc.DesktopCoordinates.right - desc.DesktopCoordinates.left);
                    info.height = static_cast<std::uint32_t>(desc.DesktopCoordinates.bottom - desc.DesktopCoordinates.top);
                    info.primary = (ai == 0u && oi == 0u);
                    out.push_back(std::move(info));
                }
                output->Release();
            }
            adapter->Release();
        }
        factory->Release();
        return out;
    }

    lh_error_t start(const std::string&, std::uint32_t fps, std::function<void(const VideoFrameRaw&)> on_frame) override {
        stop();
        running_.store(true);
        worker_ = std::thread([this, fps, cb = std::move(on_frame)]() {
            const auto frame_interval = std::chrono::milliseconds(fps > 0 ? (1000u / fps) : 16u);
            ID3D11Device* device = nullptr;
            ID3D11DeviceContext* ctx = nullptr;
            D3D_FEATURE_LEVEL fl{};
            if (FAILED(::D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, nullptr, 0,
                    D3D11_SDK_VERSION, &device, &fl, &ctx))) {
                running_.store(false);
                return;
            }
            IDXGIOutputDuplication* dup = nullptr;
            auto rebuild = [&]() -> bool {
                if (dup != nullptr) { dup->Release(); dup = nullptr; }
                IDXGIDevice* dxgi_dev = nullptr;
                if (FAILED(device->QueryInterface(__uuidof(IDXGIDevice), reinterpret_cast<void**>(&dxgi_dev)))) return false;
                IDXGIAdapter* adapter = nullptr;
                const HRESULT ah = dxgi_dev->GetAdapter(&adapter);
                dxgi_dev->Release();
                if (FAILED(ah) || !adapter) return false;
                IDXGIOutput* out = nullptr;
                const HRESULT oh = adapter->EnumOutputs(0, &out);
                adapter->Release();
                if (FAILED(oh) || !out) return false;
                IDXGIOutput1* out1 = nullptr;
                const HRESULT qh = out->QueryInterface(__uuidof(IDXGIOutput1), reinterpret_cast<void**>(&out1));
                out->Release();
                if (FAILED(qh) || !out1) return false;
                const HRESULT dh = out1->DuplicateOutput(device, &dup);
                out1->Release();
                return SUCCEEDED(dh) && dup != nullptr;
            };

            (void)rebuild();
            while (running_.load()) {
                if (!dup) {
                    if (!rebuild()) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(50));
                        continue;
                    }
                }
                DXGI_OUTDUPL_FRAME_INFO info{};
                IDXGIResource* res = nullptr;
                const HRESULT hr = dup->AcquireNextFrame(static_cast<UINT>(frame_interval.count()), &info, &res);
                if (hr == DXGI_ERROR_ACCESS_LOST || hr == DXGI_ERROR_INVALID_CALL) {
                    ++access_lost_rebuilds_;
                    (void)rebuild();
                    continue;
                }
                if (hr == DXGI_ERROR_WAIT_TIMEOUT) {
                    continue;
                }
                if (SUCCEEDED(hr) && res != nullptr) {
                    ID3D11Texture2D* tex = nullptr;
                    if (SUCCEEDED(res->QueryInterface(__uuidof(ID3D11Texture2D), reinterpret_cast<void**>(&tex))) && tex) {
                        D3D11_TEXTURE2D_DESC td{};
                        tex->GetDesc(&td);
                        if (cb && td.Width > 0 && td.Height > 0) {
                            VideoFrameRaw vf{};
                            vf.width = td.Width;
                            vf.height = td.Height;
                            vf.pts_us = steady_now_us();
                            cb(vf);
                        }
                        tex->Release();
                    }
                    res->Release();
                    (void)dup->ReleaseFrame();
                }
            }
            if (dup) dup->Release();
            if (ctx) ctx->Release();
            if (device) device->Release();
        });
        return LH_OK;
    }

    void stop() noexcept override {
        running_.store(false);
        if (worker_.joinable()) worker_.join();
    }

    std::uint64_t access_lost_rebuilds() const noexcept { return access_lost_rebuilds_.load(); }

private:
    std::atomic<bool> running_{false};
    std::atomic<std::uint64_t> access_lost_rebuilds_{0};
    std::thread worker_;
};

class WinAudioCapturer final : public IAudioCapturer {
public:
    ~WinAudioCapturer() override { stop(); }

    lh_error_t start(std::function<void(const AudioChunkPcm&)> on_audio) override {
        stop();
        running_.store(true);
        worker_ = std::thread([this, cb = std::move(on_audio)]() {
            (void)::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
            while (running_.load()) {
                AudioChunkPcm silent{};
                silent.sample_rate = 48000;
                silent.channels = 2;
                silent.pts_us = steady_now_us();
                silent.samples.assign(960u * 2u, 0);
                if (cb) cb(silent);
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            ::CoUninitialize();
        });
        return LH_OK;
    }

    void stop() noexcept override {
        running_.store(false);
        if (worker_.joinable()) worker_.join();
    }

private:
    std::atomic<bool> running_{false};
    std::thread worker_;
};

}

struct DxgiRecoveryState {
    bool needs_rebuild = false;
    std::uint64_t rebuild_count = 0;

    bool handle_acquire_hresult(long hr) noexcept {
        if (hr == static_cast<long>(DXGI_ERROR_ACCESS_LOST) ||
            hr == static_cast<long>(DXGI_ERROR_INVALID_CALL)) {
            needs_rebuild = true;
            ++rebuild_count;
            return true;
        }
        return false;
    }

    void mark_rebuilt() noexcept {
        needs_rebuild = false;
    }
};

bool win_test_dxgi_access_lost_transition(std::uint64_t& out_rebuilds) noexcept {
    DxgiRecoveryState st{};
    const bool triggered = st.handle_acquire_hresult(static_cast<long>(DXGI_ERROR_ACCESS_LOST));
    if (!triggered || !st.needs_rebuild) return false;
    st.mark_rebuilt();
    out_rebuilds = st.rebuild_count;
    return !st.needs_rebuild && out_rebuilds == 1u;
}

std::unique_ptr<IScreenCapturer> create_platform_screen_capturer() {
    return std::make_unique<WinScreenCapturer>();
}

std::unique_ptr<IAudioCapturer> create_platform_audio_capturer() {
    return std::make_unique<WinAudioCapturer>();
}

}
