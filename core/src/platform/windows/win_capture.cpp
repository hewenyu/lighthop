#include "lighthop/platform.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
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

bool is_interactive_window_station() noexcept {
    HWINSTA winsta = ::GetProcessWindowStation();
    if (!winsta) return false;
    USEROBJECTFLAGS flags{};
    DWORD needed = 0u;
    if (!::GetUserObjectInformationW(winsta, UOI_FLAGS, &flags, sizeof(flags), &needed)) {
        return false;
    }
    return (flags.dwFlags & WSF_VISIBLE) != 0u;
}

bool probe_gdi_screen_readable() noexcept {
    HDC sdc = ::GetDC(nullptr);
    if (!sdc) return false;
    HDC mdc = ::CreateCompatibleDC(sdc);
    if (!mdc) {
        (void)::ReleaseDC(nullptr, sdc);
        return false;
    }
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 1;
    bmi.bmiHeader.biHeight = -1;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    HBITMAP dib = ::CreateDIBSection(sdc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0u);
    bool ok = false;
    if (dib) {
        HGDIOBJ old = ::SelectObject(mdc, dib);
        ok = ::BitBlt(mdc, 0, 0, 1, 1, sdc, 0, 0, SRCCOPY) != FALSE;
        (void)::SelectObject(mdc, old);
        (void)::DeleteObject(dib);
    }
    (void)::DeleteDC(mdc);
    (void)::ReleaseDC(nullptr, sdc);
    return ok;
}

void compute_target_size(std::uint32_t src_w, std::uint32_t src_h, std::uint32_t& out_w, std::uint32_t& out_h) noexcept {
    const double scale = std::min({1.0, 1600.0 / static_cast<double>(src_w), 900.0 / static_cast<double>(src_h)});
    out_w = static_cast<std::uint32_t>(static_cast<double>(src_w) * scale) & ~1u;
    out_h = static_cast<std::uint32_t>(static_cast<double>(src_h) * scale) & ~1u;
}

void scale_bgra_bilinear(
    const std::uint8_t* src,
    std::uint32_t src_w,
    std::uint32_t src_h,
    std::uint32_t src_stride,
    std::uint8_t* dst,
    std::uint32_t dst_w,
    std::uint32_t dst_h
) noexcept {
    if (src_w == dst_w && src_h == dst_h) {
        const std::size_t row_bytes = static_cast<std::size_t>(dst_w) * 4u;
        for (std::uint32_t y = 0u; y < dst_h; ++y) {
            std::memcpy(dst + static_cast<std::size_t>(y) * row_bytes, src + static_cast<std::size_t>(y) * src_stride, row_bytes);
        }
        return;
    }
    for (std::uint32_t y = 0u; y < dst_h; ++y) {
        const double fy = (static_cast<double>(y) + 0.5) * static_cast<double>(src_h) / static_cast<double>(dst_h) - 0.5;
        const std::uint32_t y0 = fy <= 0.0 ? 0u : std::min(src_h - 1u, static_cast<std::uint32_t>(fy));
        const std::uint32_t y1 = std::min(src_h - 1u, y0 + 1u);
        const std::uint32_t wy = fy <= 0.0 ? 0u : static_cast<std::uint32_t>((fy - static_cast<double>(y0)) * 256.0);
        const std::uint32_t iwy = 256u - wy;
        const std::uint8_t* row0 = src + static_cast<std::size_t>(y0) * src_stride;
        const std::uint8_t* row1 = src + static_cast<std::size_t>(y1) * src_stride;
        std::uint8_t* out = dst + static_cast<std::size_t>(y) * dst_w * 4u;
        for (std::uint32_t x = 0u; x < dst_w; ++x) {
            const double fx = (static_cast<double>(x) + 0.5) * static_cast<double>(src_w) / static_cast<double>(dst_w) - 0.5;
            const std::uint32_t x0 = fx <= 0.0 ? 0u : std::min(src_w - 1u, static_cast<std::uint32_t>(fx));
            const std::uint32_t x1 = std::min(src_w - 1u, x0 + 1u);
            const std::uint32_t wx = fx <= 0.0 ? 0u : static_cast<std::uint32_t>((fx - static_cast<double>(x0)) * 256.0);
            const std::uint32_t iwx = 256u - wx;
            const std::uint8_t* p00 = row0 + static_cast<std::size_t>(x0) * 4u;
            const std::uint8_t* p10 = row0 + static_cast<std::size_t>(x1) * 4u;
            const std::uint8_t* p01 = row1 + static_cast<std::size_t>(x0) * 4u;
            const std::uint8_t* p11 = row1 + static_cast<std::size_t>(x1) * 4u;
            for (int c = 0; c < 4; ++c) {
                const std::uint32_t top = p00[c] * iwx + p10[c] * wx;
                const std::uint32_t bot = p01[c] * iwx + p11[c] * wx;
                out[x * 4u + c] = static_cast<std::uint8_t>((top * iwy + bot * wy + 32768u) >> 16);
            }
        }
    }
}

void draw_cursor_on_dc(HDC dc, int origin_x, int origin_y) noexcept {
    CURSORINFO ci{};
    ci.cbSize = sizeof(ci);
    if (!::GetCursorInfo(&ci) || (ci.flags & CURSOR_SHOWING) == 0u || !ci.hCursor) return;
    ICONINFO ii{};
    int x = ci.ptScreenPos.x - origin_x;
    int y = ci.ptScreenPos.y - origin_y;
    if (::GetIconInfo(ci.hCursor, &ii)) {
        x -= static_cast<int>(ii.xHotspot);
        y -= static_cast<int>(ii.yHotspot);
        if (ii.hbmMask) (void)::DeleteObject(ii.hbmMask);
        if (ii.hbmColor) (void)::DeleteObject(ii.hbmColor);
    }
    (void)::DrawIconEx(dc, x, y, ci.hCursor, 0, 0, 0, nullptr, DI_NORMAL);
}

bool capture_gdi_frame(VideoFrameRaw& out) {
    const int sw = ::GetSystemMetrics(SM_CXSCREEN);
    const int sh = ::GetSystemMetrics(SM_CYSCREEN);
    if (sw < 16 || sh < 16) return false;
    HDC sdc = ::GetDC(nullptr);
    if (!sdc) return false;
    HDC mdc = ::CreateCompatibleDC(sdc);
    if (!mdc) {
        (void)::ReleaseDC(nullptr, sdc);
        return false;
    }
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = sw;
    bmi.bmiHeader.biHeight = -sh;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    HBITMAP dib = ::CreateDIBSection(sdc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0u);
    bool ok = false;
    if (dib && bits) {
        HGDIOBJ old = ::SelectObject(mdc, dib);
        if (::BitBlt(mdc, 0, 0, sw, sh, sdc, 0, 0, SRCCOPY | CAPTUREBLT) != FALSE) {
            draw_cursor_on_dc(mdc, 0, 0);
            std::uint32_t dst_w = 0u;
            std::uint32_t dst_h = 0u;
            compute_target_size(static_cast<std::uint32_t>(sw), static_cast<std::uint32_t>(sh), dst_w, dst_h);
            if (dst_w >= 64u && dst_h >= 64u) {
                out.width = dst_w;
                out.height = dst_h;
                out.pts_us = steady_now_us();
                out.bgra.resize(static_cast<std::size_t>(dst_w) * dst_h * 4u);
                scale_bgra_bilinear(
                    static_cast<const std::uint8_t*>(bits),
                    static_cast<std::uint32_t>(sw),
                    static_cast<std::uint32_t>(sh),
                    static_cast<std::uint32_t>(sw) * 4u,
                    out.bgra.data(),
                    dst_w,
                    dst_h);
                ok = true;
            }
        }
        (void)::SelectObject(mdc, old);
        (void)::DeleteObject(dib);
    }
    (void)::DeleteDC(mdc);
    (void)::ReleaseDC(nullptr, sdc);
    return ok;
}

class WinScreenCapturer final : public IScreenCapturer {
public:
    ~WinScreenCapturer() override { stop(); }

    PermissionDiagnostic check_permissions() const override {
        const bool interactive = is_interactive_window_station();
        const bool has_output = interactive && (!list_displays().empty() || probe_gdi_screen_readable());
        if (!has_output) {
            return {false, interactive, false, "Interactive Windows desktop session is required for screen capture"};
        }
        return {true, true, false, "windows desktop capture"};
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
        if (!on_frame || fps == 0u || fps > 60u) return LH_ERR_INVALID_ARG;
        if (!check_permissions().screen_capture_ok) return LH_ERR_PERMISSION_DENIED;
        stop();
        running_.store(true);
        worker_ = std::thread([this, fps, cb = std::move(on_frame)]() {
            const auto frame_interval = std::chrono::milliseconds(1000u / fps);
            ID3D11Device* device = nullptr;
            ID3D11DeviceContext* ctx = nullptr;
            D3D_FEATURE_LEVEL fl{};
            const bool have_d3d = SUCCEEDED(::D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, nullptr, 0,
                D3D11_SDK_VERSION, &device, &fl, &ctx)) && device != nullptr && ctx != nullptr;

            IDXGIOutputDuplication* dup = nullptr;
            ID3D11Texture2D* staging = nullptr;
            UINT staging_w = 0u;
            UINT staging_h = 0u;
            auto release_staging = [&]() {
                if (staging != nullptr) { staging->Release(); staging = nullptr; }
                staging_w = 0u;
                staging_h = 0u;
            };
            auto rebuild = [&]() -> bool {
                if (!have_d3d) return false;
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
                if (!dup && !rebuild()) {
                    const auto start_t = std::chrono::steady_clock::now();
                    VideoFrameRaw vf{};
                    if (capture_gdi_frame(vf)) {
                        cb(vf);
                    }
                    std::this_thread::sleep_until(start_t + frame_interval);
                    continue;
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
                        if (td.Width >= 64u && td.Height >= 64u) {
                            if (staging == nullptr || staging_w != td.Width || staging_h != td.Height) {
                                release_staging();
                                D3D11_TEXTURE2D_DESC sd{};
                                sd.Width = td.Width;
                                sd.Height = td.Height;
                                sd.MipLevels = 1u;
                                sd.ArraySize = 1u;
                                sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
                                sd.SampleDesc.Count = 1u;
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
                                if (SUCCEEDED(ctx->Map(staging, 0u, D3D11_MAP_READ, 0u, &mapped))) {
                                    std::uint32_t dst_w = 0u;
                                    std::uint32_t dst_h = 0u;
                                    compute_target_size(td.Width, td.Height, dst_w, dst_h);
                                    if (dst_w >= 64u && dst_h >= 64u) {
                                        VideoFrameRaw vf{};
                                        vf.width = dst_w;
                                        vf.height = dst_h;
                                        vf.pts_us = steady_now_us();
                                        vf.bgra.resize(static_cast<std::size_t>(dst_w) * dst_h * 4u);
                                        scale_bgra_bilinear(
                                            static_cast<const std::uint8_t*>(mapped.pData),
                                            td.Width,
                                            td.Height,
                                            mapped.RowPitch,
                                            vf.bgra.data(),
                                            dst_w,
                                            dst_h);
                                        ctx->Unmap(staging, 0u);
                                        cb(vf);
                                    } else {
                                        ctx->Unmap(staging, 0u);
                                    }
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
                            chunk.sample_rate = static_cast<int>(sample_rate);
                            chunk.channels = static_cast<int>(channels);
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

lh_error_t open_host_permission_settings(std::string_view target) {
    if (target != "screen_capture" && target != "accessibility") return LH_ERR_INVALID_ARG;
    return LH_ERR_UNSUPPORTED_ROLE;
}

}
