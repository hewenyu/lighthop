#include "lighthop/platform.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>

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
    const double scale = std::min({1.0, 1920.0 / static_cast<double>(src_w), 1080.0 / static_cast<double>(src_h)});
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
    std::vector<std::uint32_t> x0_lut(dst_w);
    std::vector<std::uint32_t> x1_lut(dst_w);
    std::vector<std::uint32_t> wx_lut(dst_w);
    for (std::uint32_t x = 0u; x < dst_w; ++x) {
        const std::int64_t num = (static_cast<std::int64_t>(x) * 2 + 1) * src_w - dst_w;
        const std::int64_t denom = static_cast<std::int64_t>(dst_w) * 2;
        if (num <= 0) {
            x0_lut[x] = 0u;
            x1_lut[x] = 0u;
            wx_lut[x] = 0u;
        } else {
            const std::uint32_t fx256 = static_cast<std::uint32_t>((num * 256) / denom);
            const std::uint32_t x0 = std::min(src_w - 1u, fx256 >> 8);
            x0_lut[x] = x0;
            x1_lut[x] = std::min(src_w - 1u, x0 + 1u);
            wx_lut[x] = (x0 == src_w - 1u) ? 0u : (fx256 & 0xFFu);
        }
    }
    const std::int64_t y_denom = static_cast<std::int64_t>(dst_h) * 2;
    for (std::uint32_t y = 0u; y < dst_h; ++y) {
        const std::int64_t y_num = (static_cast<std::int64_t>(y) * 2 + 1) * src_h - dst_h;
        std::uint32_t y0 = 0u, y1 = 0u, wy = 0u;
        if (y_num > 0) {
            const std::uint32_t fy256 = static_cast<std::uint32_t>((y_num * 256) / y_denom);
            y0 = std::min(src_h - 1u, fy256 >> 8);
            y1 = std::min(src_h - 1u, y0 + 1u);
            wy = (y0 == src_h - 1u) ? 0u : (fy256 & 0xFFu);
        }
        const std::uint32_t iwy = 256u - wy;
        const std::uint8_t* row0 = src + static_cast<std::size_t>(y0) * src_stride;
        const std::uint8_t* row1 = src + static_cast<std::size_t>(y1) * src_stride;
        std::uint8_t* out = dst + static_cast<std::size_t>(y) * dst_w * 4u;
        for (std::uint32_t x = 0u; x < dst_w; ++x) {
            const std::uint32_t wx = wx_lut[x];
            const std::uint32_t iwx = 256u - wx;
            const std::uint8_t* p00 = row0 + static_cast<std::size_t>(x0_lut[x]) * 4u;
            const std::uint8_t* p10 = row0 + static_cast<std::size_t>(x1_lut[x]) * 4u;
            const std::uint8_t* p01 = row1 + static_cast<std::size_t>(x0_lut[x]) * 4u;
            const std::uint8_t* p11 = row1 + static_cast<std::size_t>(x1_lut[x]) * 4u;
            for (int c = 0; c < 4; ++c) {
                const std::uint32_t top = p00[c] * iwx + p10[c] * wx;
                const std::uint32_t bot = p01[c] * iwx + p11[c] * wx;
                out[x * 4u + c] = static_cast<std::uint8_t>((top * iwy + bot * wy + 32768u) >> 16);
            }
        }
    }
}

void composite_cursor_bgra(VideoFrameRaw& vf, std::uint32_t src_w, std::uint32_t src_h) noexcept {
    CURSORINFO ci{};
    ci.cbSize = sizeof(ci);
    if (!::GetCursorInfo(&ci) || (ci.flags & CURSOR_SHOWING) == 0u || !ci.hCursor) return;
    if (src_w == 0u || src_h == 0u || vf.width == 0u || vf.height == 0u) return;
    ICONINFO ii{};
    int cx = ci.ptScreenPos.x;
    int cy = ci.ptScreenPos.y;
    if (::GetIconInfo(ci.hCursor, &ii)) {
        cx -= static_cast<int>(ii.xHotspot);
        cy -= static_cast<int>(ii.yHotspot);
        if (ii.hbmMask) (void)::DeleteObject(ii.hbmMask);
        if (ii.hbmColor) (void)::DeleteObject(ii.hbmColor);
    }
    const int dst_x = static_cast<int>((static_cast<std::int64_t>(cx) * vf.width) / src_w);
    const int dst_y = static_cast<int>((static_cast<std::int64_t>(cy) * vf.height) / src_h);
    constexpr int kSize = 32;
    HDC sdc = ::GetDC(nullptr);
    if (!sdc) return;
    HDC mdc = ::CreateCompatibleDC(sdc);
    if (!mdc) {
        (void)::ReleaseDC(nullptr, sdc);
        return;
    }
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = kSize;
    bmi.bmiHeader.biHeight = -kSize;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    HBITMAP dib = ::CreateDIBSection(sdc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0u);
    if (dib && bits) {
        HGDIOBJ old = ::SelectObject(mdc, dib);
        auto* cbuf = static_cast<std::uint8_t*>(bits);
        for (int y = 0; y < kSize; ++y) {
            const int py = dst_y + y;
            if (py < 0 || py >= static_cast<int>(vf.height)) continue;
            for (int x = 0; x < kSize; ++x) {
                const int px = dst_x + x;
                if (px < 0 || px >= static_cast<int>(vf.width)) continue;
                std::memcpy(cbuf + (y * kSize + x) * 4,
                    vf.bgra.data() + (static_cast<std::size_t>(py) * vf.width + px) * 4u, 4u);
            }
        }
        (void)::DrawIconEx(mdc, 0, 0, ci.hCursor, 0, 0, 0, nullptr, DI_NORMAL);
        for (int y = 0; y < kSize; ++y) {
            const int py = dst_y + y;
            if (py < 0 || py >= static_cast<int>(vf.height)) continue;
            for (int x = 0; x < kSize; ++x) {
                const int px = dst_x + x;
                if (px < 0 || px >= static_cast<int>(vf.width)) continue;
                std::memcpy(vf.bgra.data() + (static_cast<std::size_t>(py) * vf.width + px) * 4u,
                    cbuf + (y * kSize + x) * 4, 4u);
            }
        }
        (void)::SelectObject(mdc, old);
        (void)::DeleteObject(dib);
    }
    (void)::DeleteDC(mdc);
    (void)::ReleaseDC(nullptr, sdc);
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
            VideoFrameRaw last_dxgi_frame{};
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
                    if (!last_dxgi_frame.bgra.empty()) {
                        last_dxgi_frame.pts_us = steady_now_us();
                        cb(last_dxgi_frame);
                    }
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
                                        composite_cursor_bgra(vf, td.Width, td.Height);
                                        last_dxgi_frame = vf;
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
}

std::unique_ptr<IScreenCapturer> create_platform_screen_capturer() {
    return std::make_unique<WinScreenCapturer>();
}

lh_error_t open_host_permission_settings(std::string_view target) {
    if (target != "screen_capture" && target != "accessibility") return LH_ERR_INVALID_ARG;
    return LH_ERR_UNSUPPORTED_ROLE;
}

}
