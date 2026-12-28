#include <fcntl.h>
#include <mach-o/dyld.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {

volatile sig_atomic_t g_stop_signal = 0;
volatile sig_atomic_t g_ui_pid = 0;

void handle_signal(int sig) noexcept {
    g_stop_signal = sig;
    const pid_t pid = static_cast<pid_t>(g_ui_pid);
    if (pid > 0) {
        (void)::kill(pid, SIGTERM);
    }
}

bool set_cloexec(int fd) noexcept {
    const int flags = ::fcntl(fd, F_GETFD);
    if (flags < 0) return false;
    return ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
}

std::string executable_dir() {
    uint32_t size = 0;
    (void)::_NSGetExecutablePath(nullptr, &size);
    if (size == 0u) return {};
    std::string raw(size, '\0');
    if (::_NSGetExecutablePath(raw.data(), &size) != 0) return {};
    char resolved[PATH_MAX];
    const char* path = ::realpath(raw.c_str(), resolved);
    const std::string full = path != nullptr ? std::string(path) : std::string(raw.c_str());
    const std::size_t slash = full.rfind('/');
    return slash == std::string::npos ? std::string{} : full.substr(0u, slash);
}

std::string trim_whitespace(std::string s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ' || s.back() == '\t')) {
        s.pop_back();
    }
    std::size_t start = 0u;
    while (start < s.size() && (s[start] == '\r' || s[start] == '\n' || s[start] == ' ' || s[start] == '\t')) {
        ++start;
    }
    return s.substr(start);
}

bool read_nonempty_file(const std::string& path, std::string& out) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    out = trim_whitespace(oss.str());
    return !out.empty();
}

void cleanup_daemon(pid_t daemon_pid, int& stdin_write_fd) noexcept {
    if (stdin_write_fd >= 0) {
        ::close(stdin_write_fd);
        stdin_write_fd = -1;
    }
    if (daemon_pid <= 0) return;
    int status = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < deadline) {
        const pid_t r = ::waitpid(daemon_pid, &status, WNOHANG);
        if (r == daemon_pid || (r < 0 && errno == ECHILD)) return;
        ::usleep(20000);
    }
    (void)::kill(daemon_pid, SIGTERM);
    const auto term_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < term_deadline) {
        const pid_t r = ::waitpid(daemon_pid, &status, WNOHANG);
        if (r == daemon_pid || (r < 0 && errno == ECHILD)) return;
        ::usleep(20000);
    }
    (void)::kill(daemon_pid, SIGKILL);
    while (::waitpid(daemon_pid, &status, 0) < 0 && errno == EINTR) {}
}

void cleanup_ui_process(pid_t ui_pid, int& ui_status) noexcept {
    if (ui_pid <= 0) return;
    (void)::kill(ui_pid, SIGTERM);
    const auto ui_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < ui_deadline) {
        const pid_t r = ::waitpid(ui_pid, &ui_status, WNOHANG);
        if (r == ui_pid || (r < 0 && errno == ECHILD)) return;
        ::usleep(20000);
    }
    (void)::kill(ui_pid, SIGKILL);
    while (::waitpid(ui_pid, &ui_status, 0) < 0 && errno == EINTR) {}
}

void cleanup_runtime_dir(const std::string& endpoint_file, const std::string& runtime_dir) noexcept {
    if (!endpoint_file.empty()) (void)::unlink(endpoint_file.c_str());
    if (!runtime_dir.empty()) (void)::rmdir(runtime_dir.c_str());
}

}

int main(int argc, char** argv) {
    const std::string dir = executable_dir();
    if (dir.empty()) {
        std::fprintf(stderr, "Lighthop: failed to resolve executable path\n");
        return 1;
    }
    const std::string daemon_bin = dir + "/lighthop_ipc_daemon";
    const std::string ui_bin = dir + "/lighthop-ui";

    const char* tmp_env = std::getenv("TMPDIR");
    std::string base_tmp = (tmp_env != nullptr && tmp_env[0] != '\0') ? std::string(tmp_env) : std::string("/tmp");
    while (base_tmp.size() > 1u && base_tmp.back() == '/') base_tmp.pop_back();
    std::string tmpl = base_tmp + "/lighthop.XXXXXX";
    std::vector<char> tmpl_buf(tmpl.begin(), tmpl.end());
    tmpl_buf.push_back('\0');
    if (::mkdtemp(tmpl_buf.data()) == nullptr) {
        std::fprintf(stderr, "Lighthop: mkdtemp failed\n");
        return 1;
    }
    const std::string runtime_dir(tmpl_buf.data());
    (void)::chmod(runtime_dir.c_str(), static_cast<mode_t>(0700));
    const std::string endpoint_file = runtime_dir + "/endpoint.json";

    int stdin_pipe[2]{-1, -1};
    int stdout_pipe[2]{-1, -1};
    if (::pipe(stdin_pipe) != 0 || ::pipe(stdout_pipe) != 0) {
        if (stdin_pipe[0] >= 0) ::close(stdin_pipe[0]);
        if (stdin_pipe[1] >= 0) ::close(stdin_pipe[1]);
        if (stdout_pipe[0] >= 0) ::close(stdout_pipe[0]);
        if (stdout_pipe[1] >= 0) ::close(stdout_pipe[1]);
        cleanup_runtime_dir(endpoint_file, runtime_dir);
        return 1;
    }
    (void)set_cloexec(stdin_pipe[1]);
    (void)set_cloexec(stdout_pipe[0]);

    const pid_t daemon_pid = ::fork();
    if (daemon_pid < 0) {
        ::close(stdin_pipe[0]);
        ::close(stdin_pipe[1]);
        ::close(stdout_pipe[0]);
        ::close(stdout_pipe[1]);
        cleanup_runtime_dir(endpoint_file, runtime_dir);
        return 1;
    }
    if (daemon_pid == 0) {
        (void)::dup2(stdin_pipe[0], STDIN_FILENO);
        (void)::dup2(stdout_pipe[1], STDOUT_FILENO);
        ::close(stdin_pipe[0]);
        ::close(stdin_pipe[1]);
        ::close(stdout_pipe[0]);
        ::close(stdout_pipe[1]);
        char* d_argv[] = {
            const_cast<char*>(daemon_bin.c_str()),
            const_cast<char*>("--endpoint-file"),
            const_cast<char*>(endpoint_file.c_str()),
            const_cast<char*>("--until-stdin-closes"),
            nullptr,
        };
        (void)::execv(daemon_bin.c_str(), d_argv);
        ::_exit(127);
    }

    ::close(stdin_pipe[0]);
    ::close(stdout_pipe[1]);
    int daemon_stdin = stdin_pipe[1];

    bool ready = false;
    std::string ready_buf;
    std::string endpoint_json;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (std::chrono::steady_clock::now() < deadline) {
        pollfd pfd{stdout_pipe[0], POLLIN, 0};
        const int pr = ::poll(&pfd, 1, 50);
        if (pr > 0 && (pfd.revents & POLLIN) != 0) {
            char chunk[256];
            const ssize_t n = ::read(stdout_pipe[0], chunk, sizeof(chunk));
            if (n > 0) {
                ready_buf.append(chunk, static_cast<std::size_t>(n));
                if (ready_buf.find("READY ") != std::string::npos && ready_buf.find('\n') != std::string::npos) {
                    ready = true;
                }
            } else if (n == 0) {
                break;
            }
        }
        if (ready && read_nonempty_file(endpoint_file, endpoint_json)) {
            break;
        }
        int dstatus = 0;
        if (::waitpid(daemon_pid, &dstatus, WNOHANG) == daemon_pid) {
            break;
        }
    }
    ::close(stdout_pipe[0]);

    if (!ready || endpoint_json.empty()) {
        std::fprintf(stderr, "Lighthop: core IPC daemon did not become ready\n");
        cleanup_daemon(daemon_pid, daemon_stdin);
        cleanup_runtime_dir(endpoint_file, runtime_dir);
        return 1;
    }

    struct sigaction sa{};
    sa.sa_handler = handle_signal;
    sa.sa_flags = 0;
    sigemptyset(&sa.sa_mask);
    (void)::sigaction(SIGINT, &sa, nullptr);
    (void)::sigaction(SIGTERM, &sa, nullptr);
    (void)::sigaction(SIGHUP, &sa, nullptr);
    (void)::signal(SIGPIPE, SIG_IGN);

    if (::setenv("LH_ENDPOINT", endpoint_json.c_str(), 1) != 0) {
        cleanup_daemon(daemon_pid, daemon_stdin);
        cleanup_runtime_dir(endpoint_file, runtime_dir);
        return 1;
    }

    const pid_t ui_pid = ::fork();
    if (ui_pid < 0) {
        cleanup_daemon(daemon_pid, daemon_stdin);
        cleanup_runtime_dir(endpoint_file, runtime_dir);
        return 1;
    }
    if (ui_pid == 0) {
        std::vector<char*> ui_argv;
        ui_argv.reserve(static_cast<std::size_t>(argc) + 1u);
        ui_argv.push_back(const_cast<char*>(ui_bin.c_str()));
        for (int i = 1; i < argc; ++i) {
            ui_argv.push_back(argv[i]);
        }
        ui_argv.push_back(nullptr);
        (void)::execv(ui_bin.c_str(), ui_argv.data());
        ::_exit(127);
    }
    g_ui_pid = static_cast<sig_atomic_t>(ui_pid);
    if (g_stop_signal != 0) {
        (void)::kill(ui_pid, SIGTERM);
    }

    int ui_status = 0;
    bool ui_exited = false;
    bool daemon_exited = false;
    while (!ui_exited && !daemon_exited) {
        if (g_stop_signal != 0) {
            cleanup_ui_process(ui_pid, ui_status);
            ui_exited = true;
            break;
        }
        int status = 0;
        const pid_t r = ::waitpid(-1, &status, 0);
        if (r == ui_pid) {
            ui_status = status;
            ui_exited = true;
        } else if (r == daemon_pid) {
            daemon_exited = true;
            cleanup_ui_process(ui_pid, ui_status);
            ui_exited = true;
        } else if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == ECHILD) {
                ui_exited = true;
                break;
            }
            break;
        }
    }
    g_ui_pid = 0;

    cleanup_daemon(daemon_exited ? -1 : daemon_pid, daemon_stdin);
    cleanup_runtime_dir(endpoint_file, runtime_dir);

    if (g_stop_signal != 0) return 0;
    if (daemon_exited) return 1;
    if (WIFEXITED(ui_status)) return WEXITSTATUS(ui_status);
    if (WIFSIGNALED(ui_status)) return 128 + WTERMSIG(ui_status);
    return 0;
}
