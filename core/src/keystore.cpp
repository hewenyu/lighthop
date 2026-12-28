#include "lighthop/keystore.hpp"
#include "lighthop/crypto.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#include <wincrypt.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#if defined(__APPLE__)
#include <TargetConditionals.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#endif

namespace lighthop::crypto {

namespace {

constexpr std::uint8_t kSealMagicV2[4] = {'L', 'H', 'S', '2'};

std::vector<std::uint8_t> build_seal_aad(std::string_view kind, std::string_view name) {
    static constexpr char kPrefix[] = "lh-keystore-seal-v2";
    // sizeof(kPrefix) includes the NUL domain separator.
    std::vector<std::uint8_t> aad;
    aad.reserve(sizeof(kPrefix) + kind.size() + 1u + name.size());
    aad.insert(aad.end(), kPrefix, kPrefix + sizeof(kPrefix));
    aad.insert(aad.end(), kind.begin(), kind.end());
    aad.push_back(':');
    aad.insert(aad.end(), name.begin(), name.end());
    return aad;
}

#ifndef _WIN32
std::string normalize_dir_path(const std::string& dir) {
    std::string normalized = dir;
    // Strip trailing slashes so lstat checks the symlink itself rather than following it.
    while (normalized.size() > 1u && normalized.back() == '/') {
        normalized.pop_back();
    }
    return normalized;
}

lh_error_t check_or_tighten_dir_mode(const std::string& normalized, struct stat& st) {
    if (!S_ISDIR(st.st_mode)) return LH_ERR_IO;
    if ((st.st_mode & 0777) != 0700) {
        if (::chmod(normalized.c_str(), static_cast<mode_t>(0700)) != 0) return LH_ERR_IO;
        if (::lstat(normalized.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) || (st.st_mode & 0777) != 0700) {
            return LH_ERR_IO;
        }
    }
    return LH_OK;
}

lh_error_t validate_existing_dir_posix(const std::string& dir) {
    if (dir.empty()) return LH_ERR_INVALID_ARG;
    const std::string normalized = normalize_dir_path(dir);
    struct stat st{};
    if (::lstat(normalized.c_str(), &st) != 0) {
        return errno == ENOENT ? LH_OK : LH_ERR_IO;
    }
    return check_or_tighten_dir_mode(normalized, st);
}

lh_error_t ensure_secure_dir_posix(const std::string& dir) {
    if (dir.empty()) return LH_ERR_INVALID_ARG;
    const std::string normalized = normalize_dir_path(dir);
    struct stat st{};
    if (::lstat(normalized.c_str(), &st) == 0) {
        return check_or_tighten_dir_mode(normalized, st);
    }
    if (errno != ENOENT) return LH_ERR_IO;
    std::error_code ec;
    std::filesystem::create_directories(normalized, ec);
    if (ec) return LH_ERR_IO;
    if (::lstat(normalized.c_str(), &st) != 0) return LH_ERR_IO;
    return check_or_tighten_dir_mode(normalized, st);
}
#endif

std::string pin_key(std::string_view server_origin, std::string_view host_device_id) {
    std::string raw;
    raw.reserve(server_origin.size() + 1u + host_device_id.size());
    raw.append(server_origin);
    raw.push_back('\n');
    raw.append(host_device_id);
    return blake2b_256_hex(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(raw.data()), raw.size()));
}

std::string slot_hash_hex(std::string_view kind, std::string_view name) {
    std::string raw;
    raw.append(kind);
    raw.push_back(':');
    raw.append(name);
    return blake2b_256_hex(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(raw.data()), raw.size()));
}

#ifdef _WIN32
std::wstring utf8_to_wide_path(std::string_view utf8) {
    if (utf8.empty()) return {};
    const int needed = ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<std::size_t>(needed), L'\0');
    (void)::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
    return out;
}

bool query_current_user_sid_bytes(std::vector<std::uint8_t>& out_sid) {
    out_sid.clear();
    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    DWORD len = 0u;
    (void)::GetTokenInformation(token, TokenUser, nullptr, 0u, &len);
    std::vector<std::uint8_t> tok_buf(len);
    bool ok = false;
    if (len >= sizeof(TOKEN_USER) && ::GetTokenInformation(token, TokenUser, tok_buf.data(), len, &len)) {
        auto* user = reinterpret_cast<TOKEN_USER*>(tok_buf.data());
        if (user->User.Sid != nullptr && ::IsValidSid(user->User.Sid)) {
            const DWORD sid_len = ::GetLengthSid(user->User.Sid);
            if (sid_len > 0u) {
                const auto* raw_sid = static_cast<const std::uint8_t*>(user->User.Sid);
                out_sid.assign(raw_sid, raw_sid + sid_len);
                ok = true;
            }
        }
    }
    ::CloseHandle(token);
    return ok;
}
#endif

bool write_file_owner_only(const std::string& path, std::span<const std::uint8_t> data) {
#ifdef _WIN32
    SECURITY_ATTRIBUTES sa{};
    SECURITY_DESCRIPTOR sd{};
    PACL dacl = nullptr;
    std::vector<std::uint8_t> tok_buf;
    SECURITY_ATTRIBUTES* sa_ptr = nullptr;
    HANDLE token = nullptr;
    if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
        DWORD len = 0u;
        (void)::GetTokenInformation(token, TokenUser, nullptr, 0u, &len);
        tok_buf.resize(len);
        if (len >= sizeof(TOKEN_USER) && ::GetTokenInformation(token, TokenUser, tok_buf.data(), len, &len)) {
            auto* user = reinterpret_cast<TOKEN_USER*>(tok_buf.data());
            EXPLICIT_ACCESSW ea{};
            ea.grfAccessPermissions = GENERIC_ALL;
            ea.grfAccessMode = SET_ACCESS;
            ea.grfInheritance = NO_INHERITANCE;
            ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
            ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(user->User.Sid);
            if (::SetEntriesInAclW(1u, &ea, nullptr, &dacl) == ERROR_SUCCESS && dacl != nullptr) {
                if (::InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
                    ::SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE) &&
                    ::SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
                    sa.nLength = sizeof(sa);
                    sa.lpSecurityDescriptor = &sd;
                    sa.bInheritHandle = FALSE;
                    sa_ptr = &sa;
                }
            }
        }
        ::CloseHandle(token);
    }
    if (sa_ptr == nullptr) {
        if (dacl != nullptr) ::LocalFree(dacl);
        return false;
    }

    const std::wstring target_w = utf8_to_wide_path(path);
    const std::wstring tmp_w = utf8_to_wide_path(path + "." + random_hex(6) + ".tmp");
    if (target_w.empty() || tmp_w.empty()) {
        ::LocalFree(dacl);
        return false;
    }
    HANDLE h = ::CreateFileW(tmp_w.c_str(), GENERIC_WRITE, 0, sa_ptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    ::LocalFree(dacl);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL ok = data.empty() || ::WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr);
    ::CloseHandle(h);
    if (!ok || written != static_cast<DWORD>(data.size())) {
        ::DeleteFileW(tmp_w.c_str());
        return false;
    }
    if (!::MoveFileExW(tmp_w.c_str(), target_w.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        ::DeleteFileW(tmp_w.c_str());
        return false;
    }
    return true;
#else
    const std::string tmp = path + "." + random_hex(6) + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, static_cast<mode_t>(0600));
    if (fd < 0) return false;
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            ::unlink(tmp.c_str());
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    if (::fsync(fd) != 0 || ::close(fd) != 0) {
        ::unlink(tmp.c_str());
        return false;
    }
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
#endif
}

bool read_file_bytes(const std::string& path, std::vector<std::uint8_t>& out, bool& found) {
    out.clear();
    found = false;
#ifdef _WIN32
    const std::wstring path_w = utf8_to_wide_path(path);
    if (path_w.empty()) return false;
    HANDLE h = ::CreateFileW(path_w.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (::GetLastError() == ERROR_FILE_NOT_FOUND || ::GetLastError() == ERROR_PATH_NOT_FOUND) return true;
        return false;
    }
    LARGE_INTEGER sz{};
    if (!::GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > (16LL << 20)) {
        ::CloseHandle(h);
        return false;
    }
    out.resize(static_cast<std::size_t>(sz.QuadPart));
    DWORD got = 0;
    const BOOL ok = out.empty() || ::ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &got, nullptr);
    ::CloseHandle(h);
    if (!ok || got != static_cast<DWORD>(out.size())) {
        out.clear();
        return false;
    }
    found = true;
    return true;
#else
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) return true;
        return false;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > (16L << 20)) {
        ::close(fd);
        return false;
    }
    out.resize(static_cast<std::size_t>(st.st_size));
    std::size_t off = 0;
    while (off < out.size()) {
        const ssize_t n = ::read(fd, out.data() + off, out.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            out.clear();
            return false;
        }
        if (n == 0) break;
        off += static_cast<std::size_t>(n);
    }
    ::close(fd);
    out.resize(off);
    found = true;
    return true;
#endif
}

}

Ed25519KeyPair::~Ed25519KeyPair() {
    wipe();
}

Ed25519KeyPair::Ed25519KeyPair(Ed25519KeyPair&& other) noexcept
    : pk(other.pk), sk(other.sk) {
    other.wipe();
}

Ed25519KeyPair& Ed25519KeyPair::operator=(Ed25519KeyPair&& other) noexcept {
    if (this != &other) {
        wipe();
        pk = other.pk;
        sk = other.sk;
        other.wipe();
    }
    return *this;
}

void Ed25519KeyPair::wipe() noexcept {
    secure_zero(sk.data(), sk.size());
}

lh_error_t Ed25519KeyPair::generate(Ed25519KeyPair& out) noexcept {
    if (!ensure_initialized()) return LH_ERR_CRYPTO;
    if (crypto_sign_ed25519_keypair(out.pk.data(), out.sk.data()) != 0) {
        out.wipe();
        return LH_ERR_CRYPTO;
    }
    return LH_OK;
}

lh_error_t Ed25519KeyPair::from_seed(std::span<const std::uint8_t, 32> seed, Ed25519KeyPair& out) noexcept {
    if (!ensure_initialized()) return LH_ERR_CRYPTO;
    if (crypto_sign_ed25519_seed_keypair(out.pk.data(), out.sk.data(), seed.data()) != 0) {
        out.wipe();
        return LH_ERR_CRYPTO;
    }
    return LH_OK;
}

std::string Ed25519KeyPair::public_key_hex() const {
    return bytes_to_hex(pk);
}

std::string Ed25519KeyPair::fingerprint_hex() const {
    return blake2b_256_hex(pk).substr(0, 16);
}

lh_error_t Ed25519KeyPair::sign(
    std::span<const std::uint8_t> message,
    std::array<std::uint8_t, kEd25519SignatureBytes>& sig_out
) const noexcept {
    if (!ensure_initialized()) return LH_ERR_CRYPTO;
    unsigned long long sig_len = 0;
    if (crypto_sign_ed25519_detached(
            sig_out.data(),
            &sig_len,
            message.empty() ? nullptr : message.data(),
            static_cast<unsigned long long>(message.size()),
            sk.data()) != 0) {
        return LH_ERR_CRYPTO;
    }
    return LH_OK;
}

bool ed25519_verify(
    std::span<const std::uint8_t, kEd25519PublicKeyBytes> pk,
    std::span<const std::uint8_t> message,
    std::span<const std::uint8_t, kEd25519SignatureBytes> sig
) noexcept {
    if (!ensure_initialized()) return false;
    return crypto_sign_ed25519_verify_detached(
               sig.data(),
               message.empty() ? nullptr : message.data(),
               static_cast<unsigned long long>(message.size()),
               pk.data()) == 0;
}

std::string bytes_to_hex(std::span<const std::uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(bytes.size() * 2u);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        out[i * 2u] = kHex[(bytes[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = kHex[bytes[i] & 0x0Fu];
    }
    return out;
}

bool hex_to_bytes(std::string_view hex, std::vector<std::uint8_t>& out) {
    out.clear();
    if ((hex.size() & 1u) != 0u) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.reserve(hex.size() / 2u);
    for (std::size_t i = 0; i < hex.size(); i += 2u) {
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1u]);
        if (hi < 0 || lo < 0) {
            out.clear();
            return false;
        }
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return true;
}

void blake2b_256(std::span<const std::uint8_t> data, std::array<std::uint8_t, kBlake2b256Bytes>& out) noexcept {
    (void)ensure_initialized();
    (void)crypto_generichash_blake2b(
        out.data(),
        out.size(),
        data.empty() ? nullptr : data.data(),
        static_cast<unsigned long long>(data.size()),
        nullptr,
        0);
}

std::string blake2b_256_hex(std::span<const std::uint8_t> data) {
    std::array<std::uint8_t, kBlake2b256Bytes> hash{};
    blake2b_256(data, hash);
    return bytes_to_hex(hash);
}

lh_error_t InMemoryKeyStore::load_or_create_device_identity(std::string_view slot_name, Ed25519KeyPair& out) {
    std::lock_guard<std::mutex> lock(mu_);
    const std::string key = "id:" + std::string(slot_name);
    auto it = blobs_.find(key);
    if (it != blobs_.end() && it->second.size() == 32u) {
        std::array<std::uint8_t, 32> seed{};
        std::copy(it->second.begin(), it->second.end(), seed.begin());
        const lh_error_t rc = Ed25519KeyPair::from_seed(seed, out);
        secure_zero(seed.data(), seed.size());
        return rc;
    }
    std::array<std::uint8_t, 32> seed{};
    if (!random_bytes(seed.data(), seed.size())) return LH_ERR_CRYPTO;
    const lh_error_t rc = Ed25519KeyPair::from_seed(seed, out);
    if (rc == LH_OK) {
        blobs_[key] = std::vector<std::uint8_t>(seed.begin(), seed.end());
    }
    secure_zero(seed.data(), seed.size());
    return rc;
}

lh_error_t InMemoryKeyStore::save_secret_blob(std::string_view key, std::span<const std::uint8_t> data) {
    std::lock_guard<std::mutex> lock(mu_);
    blobs_["blob:" + std::string(key)] = std::vector<std::uint8_t>(data.begin(), data.end());
    return LH_OK;
}

lh_error_t InMemoryKeyStore::load_secret_blob(std::string_view key, std::vector<std::uint8_t>& out, bool& found) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = blobs_.find("blob:" + std::string(key));
    if (it == blobs_.end()) {
        out.clear();
        found = false;
        return LH_OK;
    }
    out = it->second;
    found = true;
    return LH_OK;
}

lh_error_t InMemoryKeyStore::delete_secret_blob(std::string_view key) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = blobs_.find("blob:" + std::string(key));
    if (it != blobs_.end()) {
        if (!it->second.empty()) secure_zero(it->second.data(), it->second.size());
        blobs_.erase(it);
    }
    return LH_OK;
}

lh_error_t InMemoryKeyStore::check_or_pin_peer(
    std::string_view server_origin,
    std::string_view host_device_id,
    std::span<const std::uint8_t, kEd25519PublicKeyBytes> peer_pk,
    TofuResult& out
) {
    std::lock_guard<std::mutex> lock(mu_);
    const std::string k = pin_key(server_origin, host_device_id);
    std::copy(peer_pk.begin(), peer_pk.end(), out.received_pk.begin());
    auto it = pins_.find(k);
    if (it == pins_.end()) {
        std::array<std::uint8_t, kEd25519PublicKeyBytes> pinned{};
        std::copy(peer_pk.begin(), peer_pk.end(), pinned.begin());
        pins_[k] = pinned;
        out.existing_pk = pinned;
        out.status = TofuStatus::FirstUsePinned;
        return LH_OK;
    }
    out.existing_pk = it->second;
    if (sodium_memcmp(it->second.data(), peer_pk.data(), kEd25519PublicKeyBytes) == 0) {
        out.status = TofuStatus::PinnedMatch;
        return LH_OK;
    }
    out.status = TofuStatus::Mismatch;
    return LH_ERR_PEER_KEY_MISMATCH;
}

lh_error_t InMemoryKeyStore::trust_new_peer_key(
    std::string_view server_origin,
    std::string_view host_device_id,
    std::span<const std::uint8_t, kEd25519PublicKeyBytes> expected_new_pk
) {
    std::lock_guard<std::mutex> lock(mu_);
    std::array<std::uint8_t, kEd25519PublicKeyBytes> pinned{};
    std::copy(expected_new_pk.begin(), expected_new_pk.end(), pinned.begin());
    pins_[pin_key(server_origin, host_device_id)] = pinned;
    return LH_OK;
}

SealedFileKeyStore::SealedFileKeyStore(std::string directory_utf8, bool use_os_keychain)
    : dir_(std::move(directory_utf8)), use_os_keychain_(use_os_keychain) {}

SealedFileKeyStore::~SealedFileKeyStore() {
    std::lock_guard<std::mutex> lock(mu_);
    secure_zero(master_key_.data(), master_key_.size());
    key_loaded_ = false;
}

std::string SealedFileKeyStore::blob_path(std::string_view kind, std::string_view name) const {
    return (std::filesystem::path(dir_) / (slot_hash_hex(kind, name) + ".seal")).string();
}

namespace {

struct KeyWrapperRegistry {
    std::mutex mu;
    MasterKeyWrapFn wrap;
    MasterKeyUnwrapFn unwrap;
};

KeyWrapperRegistry& wrapper_registry() {
    static KeyWrapperRegistry reg;
    return reg;
}

}

void set_platform_master_key_wrapper(MasterKeyWrapFn wrap_fn, MasterKeyUnwrapFn unwrap_fn) {
    auto& reg = wrapper_registry();
    std::lock_guard<std::mutex> lock(reg.mu);
    reg.wrap = std::move(wrap_fn);
    reg.unwrap = std::move(unwrap_fn);
}

lh_error_t SealedFileKeyStore::ensure_master_key_locked(std::array<std::uint8_t, 32>& key_out) {
#ifndef _WIN32
    const lh_error_t drc = ensure_secure_dir_posix(dir_);
    if (drc != LH_OK) return drc;
#else
    std::error_code ec;
    std::filesystem::create_directories(dir_, ec);
    if (ec) return LH_ERR_IO;
#endif
    if (key_loaded_) {
        key_out = master_key_;
        return LH_OK;
    }
    if (!ensure_initialized()) return LH_ERR_CRYPTO;

    const std::string key_file = (std::filesystem::path(dir_) / "master.key").string();
    const std::string wrapped_key_file = (std::filesystem::path(dir_) / "master.key.wrapped").string();
    std::vector<std::uint8_t> raw;
    bool found = false;

    MasterKeyWrapFn wrap_fn;
    MasterKeyUnwrapFn unwrap_fn;
    {
        auto& reg = wrapper_registry();
        std::lock_guard<std::mutex> lock(reg.mu);
        wrap_fn = reg.wrap;
        unwrap_fn = reg.unwrap;
    }
    if (wrap_fn && unwrap_fn) {
        std::vector<std::uint8_t> wrapped;
        bool wrapped_found = false;
        if (!read_file_bytes(wrapped_key_file, wrapped, wrapped_found)) return LH_ERR_IO;
        if (wrapped_found && !wrapped.empty()) {
            std::vector<std::uint8_t> unwrapped;
            if (!unwrap_fn(wrapped, unwrapped) || unwrapped.size() != 32u) {
                if (!unwrapped.empty()) secure_zero(unwrapped.data(), unwrapped.size());
                return LH_ERR_CRYPTO;
            }
            std::copy(unwrapped.begin(), unwrapped.end(), master_key_.begin());
            secure_zero(unwrapped.data(), unwrapped.size());
            key_loaded_ = true;
            key_out = master_key_;
            return LH_OK;
        }
        bool plain_found = false;
        std::vector<std::uint8_t> plain_existing;
        if (read_file_bytes(key_file, plain_existing, plain_found) && plain_found && plain_existing.size() == 32u) {
            std::copy(plain_existing.begin(), plain_existing.end(), master_key_.begin());
            secure_zero(plain_existing.data(), plain_existing.size());
        } else if (!random_bytes(master_key_.data(), master_key_.size())) {
            return LH_ERR_CRYPTO;
        }
        std::vector<std::uint8_t> new_wrapped;
        if (wrap_fn(master_key_, new_wrapped) && !new_wrapped.empty() && write_file_owner_only(wrapped_key_file, new_wrapped)) {
            if (plain_found) {
                std::error_code rm_ec;
                std::filesystem::remove(key_file, rm_ec);
            }
            key_loaded_ = true;
            key_out = master_key_;
            return LH_OK;
        }
        secure_zero(master_key_.data(), master_key_.size());
        return LH_ERR_CRYPTO;
    }

#if defined(__APPLE__)
    if (use_os_keychain_) {
        bool keychain_ready = true;
#if !defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE
        struct ScopedNoKeychainInteraction {
            Boolean prev = true;
            ScopedNoKeychainInteraction() noexcept {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
                (void)SecKeychainGetUserInteractionAllowed(&prev);
                (void)SecKeychainSetUserInteractionAllowed(false);
#pragma clang diagnostic pop
            }
            ~ScopedNoKeychainInteraction() noexcept {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
                (void)SecKeychainSetUserInteractionAllowed(prev);
#pragma clang diagnostic pop
            }
        } no_ui_guard;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        SecKeychainRef default_kc = nullptr;
        SecKeychainStatus kc_status = 0;
        if (SecKeychainCopyDefault(&default_kc) != errSecSuccess || default_kc == nullptr) {
            keychain_ready = false;
        } else {
            const OSStatus st_rc = SecKeychainGetStatus(default_kc, &kc_status);
            CFRelease(default_kc);
            if (st_rc != errSecSuccess || (kc_status & kSecUnlockStateStatus) == 0u) {
                keychain_ready = false;
            }
        }
#pragma clang diagnostic pop
#endif
        if (!keychain_ready) {
            return LH_ERR_CRYPTO;
        }
        const std::string account = "lighthop.master." + blake2b_256_hex(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(dir_.data()), dir_.size())).substr(0, 16);
        CFStringRef svc = CFStringCreateWithCString(nullptr, "io.github.hewenyu.lighthop.keystore", kCFStringEncodingUTF8);
        CFStringRef acct = CFStringCreateWithCString(nullptr, account.c_str(), kCFStringEncodingUTF8);
        if (svc == nullptr || acct == nullptr) {
            if (svc != nullptr) CFRelease(svc);
            if (acct != nullptr) CFRelease(acct);
            return LH_ERR_CRYPTO;
        }
        const void* qkeys[] = {kSecClass, kSecAttrService, kSecAttrAccount, kSecReturnData, kSecMatchLimit};
        const void* qvals[] = {kSecClassGenericPassword, svc, acct, kCFBooleanTrue, kSecMatchLimitOne};
        CFDictionaryRef query = CFDictionaryCreate(nullptr, qkeys, qvals, 5, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        if (query == nullptr) {
            CFRelease(svc);
            CFRelease(acct);
            return LH_ERR_CRYPTO;
        }
        CFTypeRef result = nullptr;
        const OSStatus st = SecItemCopyMatching(query, &result);
        CFRelease(query);
        if (st == errSecSuccess) {
            if (result != nullptr && CFGetTypeID(result) == CFDataGetTypeID() &&
                CFDataGetLength(static_cast<CFDataRef>(result)) == 32) {
                const auto* ptr = CFDataGetBytePtr(static_cast<CFDataRef>(result));
                std::copy(ptr, ptr + 32, master_key_.begin());
                key_loaded_ = true;
                key_out = master_key_;
                CFRelease(result);
                CFRelease(svc);
                CFRelease(acct);
                return LH_OK;
            }
            if (result != nullptr) CFRelease(result);
            CFRelease(svc);
            CFRelease(acct);
            return LH_ERR_CRYPTO;
        }
        if (st != errSecItemNotFound) {
            if (result != nullptr) CFRelease(result);
            CFRelease(svc);
            CFRelease(acct);
            return LH_ERR_CRYPTO;
        }
        bool have_key = false;
        std::vector<std::uint8_t> existing_file;
        if (!read_file_bytes(key_file, existing_file, found)) {
            CFRelease(svc);
            CFRelease(acct);
            return LH_ERR_IO;
        }
        if (found) {
            if (existing_file.size() != 32u) {
                if (!existing_file.empty()) secure_zero(existing_file.data(), existing_file.size());
                CFRelease(svc);
                CFRelease(acct);
                return LH_ERR_CRYPTO;
            }
            std::copy(existing_file.begin(), existing_file.end(), master_key_.begin());
            secure_zero(existing_file.data(), existing_file.size());
            have_key = true;
        }
        if (!have_key && !random_bytes(master_key_.data(), master_key_.size())) {
            CFRelease(svc);
            CFRelease(acct);
            return LH_ERR_CRYPTO;
        }
        CFDataRef secret_data = CFDataCreate(nullptr, master_key_.data(), 32);
        if (secret_data == nullptr) {
            secure_zero(master_key_.data(), master_key_.size());
            CFRelease(svc);
            CFRelease(acct);
            return LH_ERR_CRYPTO;
        }
#if defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE
        const void* akeys[] = {kSecClass, kSecAttrService, kSecAttrAccount, kSecValueData, kSecAttrAccessible};
        const void* avals[] = {kSecClassGenericPassword, svc, acct, secret_data, kSecAttrAccessibleWhenUnlockedThisDeviceOnly};
        CFDictionaryRef attrs = CFDictionaryCreate(nullptr, akeys, avals, 5, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
#else
        const void* akeys[] = {kSecClass, kSecAttrService, kSecAttrAccount, kSecValueData};
        const void* avals[] = {kSecClassGenericPassword, svc, acct, secret_data};
        CFDictionaryRef attrs = CFDictionaryCreate(nullptr, akeys, avals, 4, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
#endif
        OSStatus write_st = errSecAllocate;
        if (attrs != nullptr) {
            write_st = SecItemAdd(attrs, nullptr);
            CFRelease(attrs);
        }
        if (write_st == errSecDuplicateItem) {
            const void* uqkeys[] = {kSecClass, kSecAttrService, kSecAttrAccount};
            const void* uqvals[] = {kSecClassGenericPassword, svc, acct};
            CFDictionaryRef uquery = CFDictionaryCreate(nullptr, uqkeys, uqvals, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
#if defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE
            const void* uakeys[] = {kSecValueData, kSecAttrAccessible};
            const void* uavals[] = {secret_data, kSecAttrAccessibleWhenUnlockedThisDeviceOnly};
            CFDictionaryRef uattrs = CFDictionaryCreate(nullptr, uakeys, uavals, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
#else
            const void* uakeys[] = {kSecValueData};
            const void* uavals[] = {secret_data};
            CFDictionaryRef uattrs = CFDictionaryCreate(nullptr, uakeys, uavals, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
#endif
            if (uquery != nullptr && uattrs != nullptr) {
                write_st = SecItemUpdate(uquery, uattrs);
            } else {
                write_st = errSecAllocate;
            }
            if (uquery != nullptr) CFRelease(uquery);
            if (uattrs != nullptr) CFRelease(uattrs);
        }
        CFRelease(secret_data);
        CFRelease(svc);
        CFRelease(acct);
        if (write_st != errSecSuccess) {
            secure_zero(master_key_.data(), master_key_.size());
            return LH_ERR_CRYPTO;
        }
        if (have_key) {
            std::error_code rm_ec;
            std::filesystem::remove(key_file, rm_ec);
        }
        key_loaded_ = true;
        key_out = master_key_;
        return LH_OK;
    }
#else
    (void)use_os_keychain_;
#endif

    if (!read_file_bytes(key_file, raw, found)) return LH_ERR_IO;
    if (found && !raw.empty()) {
#ifdef _WIN32
        DATA_BLOB in_blob{static_cast<DWORD>(raw.size()), raw.data()};
        DATA_BLOB out_blob{};
        BOOL unprotected_ok = ::CryptUnprotectData(
            &in_blob, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob);
        if (!unprotected_ok) {
            std::vector<std::uint8_t> sid_bytes;
            if (query_current_user_sid_bytes(sid_bytes)) {
                DATA_BLOB entropy{static_cast<DWORD>(sid_bytes.size()), sid_bytes.data()};
                unprotected_ok = ::CryptUnprotectData(
                    &in_blob, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob);
            }
        }
        if (!unprotected_ok) {
            return LH_ERR_CRYPTO;
        }
        if (out_blob.cbData != 32u) {
            secure_zero(out_blob.pbData, out_blob.cbData);
            ::LocalFree(out_blob.pbData);
            return LH_ERR_CRYPTO;
        }
        std::copy(out_blob.pbData, out_blob.pbData + 32, master_key_.begin());
        secure_zero(out_blob.pbData, out_blob.cbData);
        ::LocalFree(out_blob.pbData);
#else
        if (raw.size() != 32u) return LH_ERR_CRYPTO;
        std::copy(raw.begin(), raw.end(), master_key_.begin());
        secure_zero(raw.data(), raw.size());
#endif
        key_loaded_ = true;
        key_out = master_key_;
        return LH_OK;
    }

    if (!random_bytes(master_key_.data(), master_key_.size())) return LH_ERR_CRYPTO;
#ifdef _WIN32
    DATA_BLOB in_blob{32u, master_key_.data()};
    DATA_BLOB out_blob{};
    BOOL protected_ok = ::CryptProtectData(
        &in_blob, L"LighthopKeyStore", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob);
    if (!protected_ok) {
        // Fallback for non-interactive/passwordless sessions (SSH key login, service accounts):
        // bind machine DPAPI with the current user's SID entropy alongside owner-only protected DACL.
        std::vector<std::uint8_t> sid_bytes;
        if (query_current_user_sid_bytes(sid_bytes)) {
            DATA_BLOB entropy{static_cast<DWORD>(sid_bytes.size()), sid_bytes.data()};
            protected_ok = ::CryptProtectData(
                &in_blob,
                L"LighthopKeyStore",
                &entropy,
                nullptr,
                nullptr,
                CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE,
                &out_blob);
        }
    }
    if (!protected_ok) {
        secure_zero(master_key_.data(), master_key_.size());
        return LH_ERR_CRYPTO;
    }
    const bool ok = write_file_owner_only(key_file, std::span<const std::uint8_t>(out_blob.pbData, out_blob.cbData));
    ::LocalFree(out_blob.pbData);
    if (!ok) {
        secure_zero(master_key_.data(), master_key_.size());
        return LH_ERR_IO;
    }
#else
    if (!write_file_owner_only(key_file, master_key_)) {
        secure_zero(master_key_.data(), master_key_.size());
        return LH_ERR_IO;
    }
#endif
    key_loaded_ = true;
    key_out = master_key_;
    return LH_OK;
}

lh_error_t SealedFileKeyStore::write_sealed_locked(
    std::string_view kind,
    std::string_view name,
    std::span<const std::uint8_t> plaintext
) {
    std::array<std::uint8_t, 32> key{};
    const lh_error_t krc = ensure_master_key_locked(key);
    if (krc != LH_OK) return krc;

    constexpr std::size_t kMagicLen = sizeof(kSealMagicV2);
    constexpr std::size_t kNonceLen = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    constexpr std::size_t kTagLen = crypto_aead_xchacha20poly1305_ietf_ABYTES;
    std::array<std::uint8_t, kNonceLen> nonce{};
    if (!random_bytes(nonce.data(), nonce.size())) {
        secure_zero(key.data(), key.size());
        return LH_ERR_CRYPTO;
    }
    const auto aad = build_seal_aad(kind, name);
    // Layout: "LHS2" (4B) || nonce (24B) || ciphertext || Poly1305 tag (16B).
    std::vector<std::uint8_t> sealed(kMagicLen + kNonceLen + plaintext.size() + kTagLen);
    std::copy_n(kSealMagicV2, kMagicLen, sealed.begin());
    std::copy(nonce.begin(), nonce.end(), sealed.begin() + static_cast<std::ptrdiff_t>(kMagicLen));
    unsigned long long ct_len = 0;
    const int rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
        sealed.data() + kMagicLen + kNonceLen,
        &ct_len,
        plaintext.empty() ? nullptr : plaintext.data(),
        static_cast<unsigned long long>(plaintext.size()),
        aad.data(),
        static_cast<unsigned long long>(aad.size()),
        nullptr,
        nonce.data(),
        key.data());
    secure_zero(key.data(), key.size());
    if (rc != 0) return LH_ERR_CRYPTO;
    sealed.resize(kMagicLen + kNonceLen + static_cast<std::size_t>(ct_len));
    return write_file_owner_only(blob_path(kind, name), sealed) ? LH_OK : LH_ERR_IO;
}

lh_error_t SealedFileKeyStore::read_sealed_locked(
    std::string_view kind,
    std::string_view name,
    std::vector<std::uint8_t>& out,
    bool& found
) {
    out.clear();
    found = false;
#ifndef _WIN32
    const lh_error_t drc = validate_existing_dir_posix(dir_);
    if (drc != LH_OK) return drc;
#endif
    std::vector<std::uint8_t> sealed;
    if (!read_file_bytes(blob_path(kind, name), sealed, found)) return LH_ERR_IO;
    if (!found) return LH_OK;

    constexpr std::size_t kMagicLen = sizeof(kSealMagicV2);
    constexpr std::size_t kNonceLen = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    constexpr std::size_t kTagLen = crypto_aead_xchacha20poly1305_ietf_ABYTES;
    if (sealed.size() < kMagicLen + kNonceLen + kTagLen ||
        std::memcmp(sealed.data(), kSealMagicV2, kMagicLen) != 0) {
        return LH_ERR_CRYPTO;
    }

    std::array<std::uint8_t, 32> key{};
    const lh_error_t krc = ensure_master_key_locked(key);
    if (krc != LH_OK) return krc;

    const auto aad = build_seal_aad(kind, name);
    out.resize(sealed.size() - kMagicLen - kNonceLen - kTagLen);
    unsigned long long pt_len = 0;
    const int rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
        out.empty() ? nullptr : out.data(),
        &pt_len,
        nullptr,
        sealed.data() + kMagicLen + kNonceLen,
        static_cast<unsigned long long>(sealed.size() - kMagicLen - kNonceLen),
        aad.data(),
        static_cast<unsigned long long>(aad.size()),
        sealed.data() + kMagicLen,
        key.data());
    secure_zero(key.data(), key.size());
    if (rc != 0) {
        if (!out.empty()) secure_zero(out.data(), out.size());
        out.clear();
        return LH_ERR_CRYPTO;
    }
    out.resize(static_cast<std::size_t>(pt_len));
    return LH_OK;
}

lh_error_t SealedFileKeyStore::load_or_create_device_identity(std::string_view slot_name, Ed25519KeyPair& out) {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::uint8_t> seed_vec;
    bool found = false;
    const lh_error_t rrc = read_sealed_locked("id", slot_name, seed_vec, found);
    if (rrc != LH_OK) return rrc;
    if (found) {
        if (seed_vec.size() != 32u) {
            secure_zero(seed_vec.data(), seed_vec.size());
            return LH_ERR_CRYPTO;
        }
        std::array<std::uint8_t, 32> seed{};
        std::copy(seed_vec.begin(), seed_vec.end(), seed.begin());
        secure_zero(seed_vec.data(), seed_vec.size());
        const lh_error_t rc = Ed25519KeyPair::from_seed(seed, out);
        secure_zero(seed.data(), seed.size());
        return rc;
    }
    std::array<std::uint8_t, 32> seed{};
    if (!random_bytes(seed.data(), seed.size())) return LH_ERR_CRYPTO;
    const lh_error_t wrc = write_sealed_locked("id", slot_name, seed);
    if (wrc != LH_OK) {
        secure_zero(seed.data(), seed.size());
        return wrc;
    }
    const lh_error_t rc = Ed25519KeyPair::from_seed(seed, out);
    secure_zero(seed.data(), seed.size());
    return rc;
}

lh_error_t SealedFileKeyStore::save_secret_blob(std::string_view key, std::span<const std::uint8_t> data) {
    std::lock_guard<std::mutex> lock(mu_);
    return write_sealed_locked("blob", key, data);
}

lh_error_t SealedFileKeyStore::load_secret_blob(std::string_view key, std::vector<std::uint8_t>& out, bool& found) {
    std::lock_guard<std::mutex> lock(mu_);
    return read_sealed_locked("blob", key, out, found);
}

lh_error_t SealedFileKeyStore::delete_secret_blob(std::string_view key) {
    std::lock_guard<std::mutex> lock(mu_);
#ifndef _WIN32
    const lh_error_t drc = validate_existing_dir_posix(dir_);
    if (drc != LH_OK) return drc;
#endif
    const std::string path = blob_path("blob", key);
    std::error_code ec;
    std::filesystem::remove(path, ec);
    return ec ? LH_ERR_IO : LH_OK;
}

lh_error_t SealedFileKeyStore::check_or_pin_peer(
    std::string_view server_origin,
    std::string_view host_device_id,
    std::span<const std::uint8_t, kEd25519PublicKeyBytes> peer_pk,
    TofuResult& out
) {
    std::lock_guard<std::mutex> lock(mu_);
    const std::string name = pin_key(server_origin, host_device_id);
    std::copy(peer_pk.begin(), peer_pk.end(), out.received_pk.begin());
    std::vector<std::uint8_t> stored;
    bool found = false;
    const lh_error_t rrc = read_sealed_locked("pin", name, stored, found);
    if (rrc != LH_OK) return rrc;
    if (!found) {
        const lh_error_t wrc = write_sealed_locked("pin", name, peer_pk);
        if (wrc != LH_OK) return wrc;
        std::copy(peer_pk.begin(), peer_pk.end(), out.existing_pk.begin());
        out.status = TofuStatus::FirstUsePinned;
        return LH_OK;
    }
    if (stored.size() != kEd25519PublicKeyBytes) return LH_ERR_CRYPTO;
    std::copy(stored.begin(), stored.end(), out.existing_pk.begin());
    if (sodium_memcmp(stored.data(), peer_pk.data(), kEd25519PublicKeyBytes) == 0) {
        out.status = TofuStatus::PinnedMatch;
        return LH_OK;
    }
    out.status = TofuStatus::Mismatch;
    return LH_ERR_PEER_KEY_MISMATCH;
}

lh_error_t SealedFileKeyStore::trust_new_peer_key(
    std::string_view server_origin,
    std::string_view host_device_id,
    std::span<const std::uint8_t, kEd25519PublicKeyBytes> expected_new_pk
) {
    std::lock_guard<std::mutex> lock(mu_);
    return write_sealed_locked("pin", pin_key(server_origin, host_device_id), expected_new_pk);
}

}
