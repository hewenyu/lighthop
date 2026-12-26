#include "lighthop/platform.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <audioclient.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <mmdeviceapi.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <thread>
#include <vector>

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
            ID3D11Texture2D* staging = nullptr;
            UINT staging_w = 0;
            UINT staging_h = 0;
            auto release_staging = [&]() {
                if (staging != nullptr) { staging->Release(); staging = nullptr; }
                staging_w = 0;
                staging_h = 0;
            };
            auto rebuild = [&]() -> bool {
                release_staging();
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
                            if (staging == nullptr || staging_w != td.Width || staging_h != td.Height) {
                                release_staging();
                                D3D11_TEXTURE2D_DESC sd{};
                                sd.Width = td.Width;
                                sd.Height = td.Height;
                                sd.MipLevels = 1;
                                sd.ArraySize = 1;
                                sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
                                sd.SampleDesc.Count = 1;
                                sd.Usage = D3D11_USAGE_STAGING;
                                sd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
                                if (SUCCEEDED(device->CreateTexture2D(&sd, nullptr, &staging)) && staging != nullptr) {
                                    staging_w = td.Width;
                                    staging_h = td.Height;
                                }
                            }
                            if (staging != nullptr && td.Format == DXGI_FORMAT_B8G8R8A8_UNORM) {
                                ctx->CopyResource(staging, tex);
                                D3D11_MAPPED_SUBRESOURCE mapped{};
                                if (SUCCEEDED(ctx->Map(staging, 0, D3D11_MAP_READ, 0, &mapped))) {
                                    VideoFrameRaw vf{};
                                    vf.width = td.Width;
                                    vf.height = td.Height;
                                    vf.pts_us = steady_now_us();
                                    const std::size_t row_bytes = static_cast<std::size_t>(td.Width) * 4u;
                                    vf.bgra.resize(row_bytes * static_cast<std::size_t>(td.Height));
                                    const auto* src = static_cast<const std::uint8_t*>(mapped.pData);
                                    for (UINT y = 0; y < td.Height; ++y) {
                                        std::memcpy(
                                            vf.bgra.data() + static_cast<std::size_t>(y) * row_bytes,
                                            src + static_cast<std::size_t>(y) * static_cast<std::size_t>(mapped.RowPitch),
                                            row_bytes);
                                    }
                                    ctx->Unmap(staging, 0);
                                    cb(vf);
                                }
                            }
                        }
                        tex->Release();
                    }
                    res->Release();
                    (void)dup->ReleaseFrame();
                }
            }
            release_staging();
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

bool is_ieee_float_format(const WAVEFORMATEX* wf) noexcept {
    if (wf == nullptr) return false;
    if (wf->wFormatTag == WAVE_FORMAT_IEEE_FLOAT) return true;
    if (wf->wFormatTag == WAVE_FORMAT_EXTENSIBLE && wf->cbSize >= 22u) {
        static constexpr std::uint8_t kFloatGuid[16] = {
            0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00,
            0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71
        };
        const auto* ext = reinterpret_cast<const WAVEFORMATEXTENSIBLE*>(wf);
        return std::memcmp(&ext->SubFormat, kFloatGuid, sizeof(kFloatGuid)) == 0;
    }
    return false;
}

class WinAudioCapturer final : public IAudioCapturer {
public:
    ~WinAudioCapturer() override { stop(); }

    lh_error_t start(std::function<void(const AudioChunkPcm&)> on_audio) override {
        stop();
        running_.store(true);
        worker_ = std::thread([this, cb = std::move(on_audio)]() {
            const HRESULT com_hr = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
            IMMDeviceEnumerator* enumerator = nullptr;
            IMMDevice* device = nullptr;
            IAudioClient* audio_client = nullptr;
            IAudioCaptureClient* capture_client = nullptr;
            WAVEFORMATEX* mix_fmt = nullptr;
            bool wasapi_active = false;

            if (SUCCEEDED(::CoCreateInstance(
                    __uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL,
                    __uuidof(IMMDeviceEnumerator), reinterpret_cast<void**>(&enumerator))) && enumerator != nullptr) {
                if (SUCCEEDED(enumerator->GetDefaultAudioEndpoint(eRender, eConsole, &device)) && device != nullptr) {
                    if (SUCCEEDED(device->Activate(__uuidof(IAudioClient), CLSCTX_ALL, nullptr,
                            reinterpret_cast<void**>(&audio_client))) && audio_client != nullptr) {
                        if (SUCCEEDED(audio_client->GetMixFormat(&mix_fmt)) && mix_fmt != nullptr) {
                            const REFERENCE_TIME hns_buf = 200000;
                            if (SUCCEEDED(audio_client->Initialize(
                                    AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK,
                                    hns_buf, 0, mix_fmt, nullptr))) {
                                if (SUCCEEDED(audio_client->GetService(__uuidof(IAudioCaptureClient),
                                        reinterpret_cast<void**>(&capture_client))) && capture_client != nullptr) {
                                    wasapi_active = SUCCEEDED(audio_client->Start());
                                }
                            }
                        }
                    }
                }
            }

            if (wasapi_active && mix_fmt != nullptr && capture_client != nullptr) {
                const bool is_float = is_ieee_float_format(mix_fmt);
                const std::uint32_t sample_rate = mix_fmt->nSamplesPerSec;
                const std::uint16_t channels = mix_fmt->nChannels;
                while (running_.load()) {
                    UINT32 packet_frames = 0;
                    if (FAILED(capture_client->GetNextPacketSize(&packet_frames))) break;
                    if (packet_frames == 0u) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(5));
                        continue;
                    }
                    while (packet_frames > 0u && running_.load()) {
                        BYTE* data = nullptr;
                        UINT32 num_frames = 0;
                        DWORD flags = 0;
                        if (FAILED(capture_client->GetBuffer(&data, &num_frames, &flags, nullptr, nullptr))) break;
                        if (cb && num_frames > 0u && channels > 0u) {
                            AudioChunkPcm chunk{};
                            chunk.sample_rate = sample_rate;
                            chunk.channels = channels;
                            chunk.pts_us = steady_now_us();
                            const std::size_t sample_count = static_cast<std::size_t>(num_frames) * channels;
                            chunk.samples.resize(sample_count, 0);
                            if ((flags & AUDCLNT_BUFFERFLAGS_SILENT) == 0 && data != nullptr) {
                                if (is_float && mix_fmt->wBitsPerSample == 32u) {
                                    const auto* f = reinterpret_cast<const float*>(data);
                                    for (std::size_t i = 0; i < sample_count; ++i) {
                                        const float clamped = std::clamp(f[i], -1.0f, 1.0f);
                                        chunk.samples[i] = static_cast<std::int16_t>(clamped * 32767.0f);
                                    }
                                } else if (!is_float && mix_fmt->wBitsPerSample == 16u) {
                                    std::memcpy(chunk.samples.data(), data, sample_count * sizeof(std::int16_t));
                                }
                            }
                            cb(chunk);
                        }
                        (void)capture_client->ReleaseBuffer(num_frames);
                        if (FAILED(capture_client->GetNextPacketSize(&packet_frames))) break;
                    }
                }
                (void)audio_client->Stop();
            } else {
                while (running_.load()) {
                    AudioChunkPcm silent{};
                    silent.sample_rate = 48000;
                    silent.channels = 2;
                    silent.pts_us = steady_now_us();
                    silent.samples.assign(960u * 2u, 0);
                    if (cb) cb(silent);
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                }
            }

            if (mix_fmt) ::CoTaskMemFree(mix_fmt);
            if (capture_client) capture_client->Release();
            if (audio_client) audio_client->Release();
            if (device) device->Release();
            if (enumerator) enumerator->Release();
            if (SUCCEEDED(com_hr)) ::CoUninitialize();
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
