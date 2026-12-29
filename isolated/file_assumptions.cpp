// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit.

/**
 * What we assume about files that one process writes and others read, checked on each system.
 *
 * This process is the writer. The other processes are this same program, started again. They inherit
 * nothing, and do one step at a time when asked over a pipe, so a file stays open, mapped or locked
 * in them for as long as a test needs it to.
 *
 *   ok / FAIL   an assumption, and whether it holds
 *   seen        what the system does where we assume nothing
 *
 * Usage: file_assumptions [<directory to work in> [<file system it must be on>]]
 */

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>

#include <io.h>
#else
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/mount.h>
#else
#include <sys/vfs.h>
#endif
#endif

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <limits>
#include <map>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using Bytes = std::vector<unsigned char>;
//! An error of the system: GetLastError() on Windows, errno elsewhere. 0 is none.
using Error = unsigned long;

namespace {
// ---- What the system calls are, on each system ----

#ifdef _WIN32
using Handle = HANDLE;
const Handle NO_HANDLE{INVALID_HANDLE_VALUE};
constexpr Error NOT_FOUND{ERROR_FILE_NOT_FOUND};
Error LastError() { return ::GetLastError(); }
void CloseHandleOf(Handle handle) { ::CloseHandle(handle); }

Handle OpenToRead(const fs::path& path, bool share_writes)
{
    return ::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | (share_writes ? FILE_SHARE_WRITE : 0), nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
}

Handle OpenToLock(const fs::path& path)
{
    return ::CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
}

Error TryLock(Handle file)
{
    OVERLAPPED overlapped{};
    constexpr DWORD ALL{std::numeric_limits<DWORD>::max()};
    return ::LockFileEx(file, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, ALL, ALL, &overlapped) ? 0 : LastError();
}

bool IsHeldByAnother(Error error) { return error == ERROR_LOCK_VIOLATION; }

Error SizeOf(Handle file, uint64_t& size)
{
    LARGE_INTEGER got{};
    if (!::GetFileSizeEx(file, &got)) return LastError();
    size = uint64_t(got.QuadPart);
    return 0;
}

//! Read once at an offset. At the end of the file, `got` is 0 and `end` is the error it comes as.
Error ReadOnce(Handle file, uint64_t offset, unsigned char* into, size_t length, size_t& got, Error& end)
{
    OVERLAPPED overlapped{};
    overlapped.Offset = static_cast<DWORD>(offset);
    overlapped.OffsetHigh = static_cast<DWORD>(offset >> 32);
    DWORD read{0};
    got = 0;
    if (!::ReadFile(file, into, static_cast<DWORD>(length), &read, &overlapped)) {
        const Error error{LastError()};
        if (error != ERROR_HANDLE_EOF) return error;
        end = error;
        return 0;
    }
    got = read;
    return 0;
}

//! A view of a file. `section` is how much of the file is mapped, and `view` how much of that is
//! looked at: 0 for all of it.
struct Mapping {
    HANDLE section{nullptr};
    void* view{nullptr};

    Error Map(Handle file, uint64_t section_size, size_t view_size)
    {
        section = ::CreateFileMappingW(file, nullptr, PAGE_READONLY, static_cast<DWORD>(section_size >> 32), static_cast<DWORD>(section_size), nullptr);
        if (section) view = ::MapViewOfFile(section, FILE_MAP_READ, 0, 0, view_size);
        return view ? 0 : LastError();
    }
    Error Unmap()
    {
        const bool done{::UnmapViewOfFile(view) && ::CloseHandle(section)};
        view = nullptr;
        return done ? 0 : LastError();
    }
};

int TruncateCall(std::FILE* file, uint64_t size, Error& error)
{
    _doserrno = 0;
    const int result{_chsize_s(_fileno(file), int64_t(size))};
    error = _doserrno;
    return result;
}

Error Sync(std::FILE* file)
{
    if (std::fflush(file) != 0) return LastError();
    return ::FlushFileBuffers(reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(file)))) ? 0 : LastError();
}
#else
using Handle = int;
constexpr Handle NO_HANDLE{-1};
constexpr Error NOT_FOUND{ENOENT};
Error LastError() { return Error(errno); }
void CloseHandleOf(Handle handle) { ::close(handle); }

Handle OpenToRead(const fs::path& path, bool) { return ::open(path.c_str(), O_RDONLY | O_CLOEXEC); }
Handle OpenToLock(const fs::path& path) { return ::open(path.c_str(), O_RDWR); }

Error TryLock(Handle file)
{
    struct flock lock{};
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    lock.l_start = 0;
    lock.l_len = 0;
    return ::fcntl(file, F_SETLK, &lock) == -1 ? LastError() : 0;
}

bool IsHeldByAnother(Error error) { return error == EAGAIN || error == EACCES; }

Error SizeOf(Handle file, uint64_t& size)
{
    struct stat st{};
    if (::fstat(file, &st) != 0) return LastError();
    size = uint64_t(st.st_size);
    return 0;
}

Error ReadOnce(Handle file, uint64_t offset, unsigned char* into, size_t length, size_t& got, Error&)
{
    const ssize_t read{::pread(file, into, length, off_t(offset))};
    if (read < 0) return LastError();
    got = size_t(read);
    return 0;
}

//! A view of a file. `section` and `view` are how much of it is mapped: 0 for all of it.
struct Mapping {
    void* view{nullptr};
    size_t length{0};

    Error Map(Handle file, uint64_t section_size, size_t view_size)
    {
        uint64_t size{0};
        if (const Error error{SizeOf(file, size)}) return error;
        length = view_size ? view_size : size_t(section_size ? section_size : size);
        void* const at{::mmap(nullptr, length, PROT_READ, MAP_SHARED, file, 0)};
        if (at == MAP_FAILED) return LastError();
        view = at;
        return 0;
    }
    Error Unmap()
    {
        const Error error{::munmap(view, length) == 0 ? 0 : LastError()};
        view = nullptr;
        return error;
    }
};

int TruncateCall(std::FILE* file, uint64_t size, Error& error)
{
    const int result{::ftruncate(::fileno(file), off_t(size))};
    error = result == 0 ? 0 : LastError();
    return result;
}

Error Sync(std::FILE* file)
{
    if (std::fflush(file) != 0) return LastError();
#ifdef __APPLE__
    return ::fcntl(::fileno(file), F_FULLFSYNC, 0) == -1 ? LastError() : 0;
#else
    return ::fdatasync(::fileno(file)) == 0 ? 0 : LastError();
#endif
}
#endif

// ---- What the log says ----

int g_failed{0};
int g_passed{0};

void Print(const char* tag, const std::string& what)
{
    std::printf("%-6s %s\n", tag, what.c_str());
    std::fflush(stdout);
}

void Log(const std::string& what) { Print("", what); }
void Seen(const std::string& what) { Print("seen", what); }

void Title(const std::string& what)
{
    std::printf("\n-- %s\n", what.c_str());
    std::fflush(stdout);
}

void Check(bool ok, const std::string& what)
{
    Print(ok ? "ok" : "FAIL", what);
    ++(ok ? g_passed : g_failed);
}

std::string ErrorString(Error error)
{
    if (error == 0) return "no error";
    std::string message{std::system_category().message(int(error))};
    while (!message.empty() && (message.back() == '\n' || message.back() == '\r' || message.back() == '.')) message.pop_back();
    return "error " + std::to_string(error) + ": " + message;
}

[[noreturn]] void Die(const std::string& what, Error error)
{
    Print("ERROR", what + " (" + ErrorString(error) + ")");
    std::exit(2);
}

void CheckError(Error got, Error expected, const std::string& what)
{
    Check(got == expected, what + " [" + ErrorString(got) + (got == expected ? "" : "; expected " + ErrorString(expected)) + "]");
}

void CheckSize(uint64_t got, uint64_t expected, const std::string& what)
{
    Check(got == expected, what + " [" + std::to_string(got) + " bytes" + (got == expected ? "" : "; expected " + std::to_string(expected)) + "]");
}

//! `offset` is where in the file the bytes were read, to say where they differ.
void CheckBytes(const Bytes& got, const Bytes& expected, uint64_t offset, const std::string& what)
{
    std::string detail{std::to_string(got.size()) + " bytes"};
    if (got != expected) {
        detail += "; expected " + std::to_string(expected.size());
        size_t at{0};
        while (at < got.size() && at < expected.size() && got[at] == expected[at]) ++at;
        detail += "; first difference at offset " + std::to_string(offset + at) + ", got";
        for (size_t i{at}; i < got.size() && i < at + 8; ++i) detail += " " + std::to_string(got[i]);
        detail += ", expected";
        for (size_t i{at}; i < expected.size() && i < at + 8; ++i) detail += " " + std::to_string(expected[i]);
    }
    Check(got == expected, what + " [" + detail + "]");
}

// ---- The other processes ----

enum class Op : uint32_t { OPEN, SIZE, READ, MAP, READ_MAPPED, UNMAP, CLOSE, LIST, LOCK, OPEN_UNTIL };
constexpr const char* OP_NAMES[]{"open", "size", "read", "map", "read mapped", "unmap", "close", "list directory", "lock", "open again and again"};

//! For an open, `offset` is whether the reader shares writes, which only Windows asks. For opening
//! again and again, it is whether to stop once the file is there, or else once it is not.
struct Request {
    Op op;
    uint32_t length;
    uint64_t offset;
};

//! Followed by `length` bytes.
struct ReplyHeader {
    uint32_t error;
    uint32_t length;
    uint64_t size;
    //! For a read: whether it came to the end of the file, and the error that came as, if any.
    uint32_t reached_end;
    uint32_t end_error;
};

//! Read or write some of the bytes. Returns how many, or 0 if the other end is gone.
#ifdef _WIN32
uint32_t ReadSome(Handle pipe, void* into, uint32_t length)
{
    DWORD count{0};
    return ::ReadFile(pipe, into, length, &count, nullptr) ? count : 0;
}

uint32_t WriteSome(Handle pipe, const void* from, uint32_t length)
{
    DWORD count{0};
    return ::WriteFile(pipe, from, length, &count, nullptr) ? count : 0;
}
#else
uint32_t ReadSome(Handle pipe, void* into, uint32_t length)
{
    const ssize_t count{::read(pipe, into, length)};
    return count > 0 ? uint32_t(count) : 0;
}

uint32_t WriteSome(Handle pipe, const void* from, uint32_t length)
{
    const ssize_t count{::write(pipe, from, length)};
    return count > 0 ? uint32_t(count) : 0;
}
#endif

bool PipeRead(Handle pipe, void* into, uint32_t length)
{
    auto* at{static_cast<unsigned char*>(into)};
    while (length > 0) {
        const uint32_t done{ReadSome(pipe, at, length)};
        if (done == 0) return false;
        at += done;
        length -= done;
    }
    return true;
}

bool PipeWrite(Handle pipe, const void* from, uint32_t length)
{
    const auto* at{static_cast<const unsigned char*>(from)};
    while (length > 0) {
        const uint32_t done{WriteSome(pipe, at, length)};
        if (done == 0) return false;
        at += done;
        length -= done;
    }
    return true;
}

//! Read at an offset, up to the end of the file.
Error ReadAt(Handle file, uint64_t offset, Bytes& into, ReplyHeader& reply)
{
    size_t total{0};
    while (total < into.size()) {
        size_t got{0};
        Error end{0};
        if (const Error error{ReadOnce(file, offset + total, into.data() + total, into.size() - total, got, end)}) return error;
        if (got == 0) {
            reply.reached_end = 1;
            reply.end_error = uint32_t(end);
            break;
        }
        total += got;
    }
    into.resize(total);
    return 0;
}

//! What came of opening a file again and again.
struct Openings {
    //! How often each error came. 0 is a file that was opened.
    std::map<Error, uint64_t> results;
    //! The longest time in which every try gave an error other than that there is no file.
    uint64_t longest_refusal_us{0};
};

//! Open the file at `path` and close it, until it is there or until it is not. Returns false if that
//! takes too long.
bool OpenUntil(const fs::path& path, bool there, Openings& openings)
{
    using Clock = std::chrono::steady_clock;
    const auto start{Clock::now()};
    auto last_answer{start};
    for (;;) {
        const auto before{Clock::now()};
        const Handle file{OpenToRead(path, /*share_writes=*/true)};
        const Error result{file == NO_HANDLE ? LastError() : 0};
        if (file != NO_HANDLE) CloseHandleOf(file);
        ++openings.results[result];
        const auto now{Clock::now()};
        if (result == 0 || result == NOT_FOUND) {
            last_answer = now;
        } else {
            const auto refused{std::chrono::duration_cast<std::chrono::microseconds>(now - std::max(last_answer, start)).count()};
            openings.longest_refusal_us = std::max(openings.longest_refusal_us, uint64_t(refused));
        }
        if (result == (there ? 0 : NOT_FOUND)) return true;
        if (before - start > std::chrono::seconds{10}) return false;
    }
}

//! What another process runs: one step for each request, until the pipe is closed.
int RunOther(Handle pipe, const fs::path& path)
{
    Handle file{NO_HANDLE};
    Handle lock{NO_HANDLE};
    Mapping mapping;
    Request request;
    while (PipeRead(pipe, &request, sizeof(request))) {
        ReplyHeader reply{};
        Error error{0};
        Bytes bytes;
        switch (request.op) {
        case Op::OPEN:
            // Never opened again, so that what it sees comes from the handle it had all along.
            if (file != NO_HANDLE) return 4;
            file = OpenToRead(path, request.offset != 0);
            if (file == NO_HANDLE) error = LastError();
            break;
        case Op::SIZE:
            error = SizeOf(file, reply.size);
            break;
        case Op::READ:
            bytes.resize(request.length);
            error = ReadAt(file, request.offset, bytes, reply);
            if (error) bytes.clear();
            break;
        case Op::MAP:
            error = mapping.Map(file, request.offset, request.length);
            break;
        case Op::READ_MAPPED: {
            if (!mapping.view) return 4;
            const auto* const from{static_cast<const unsigned char*>(mapping.view) + request.offset};
            bytes.assign(from, from + request.length);
            break;
        }
        case Op::UNMAP:
            error = mapping.Unmap();
            break;
        case Op::CLOSE:
            CloseHandleOf(file);
            file = NO_HANDLE;
            break;
        case Op::LIST:
            for (const auto& entry : fs::directory_iterator{path.parent_path()}) {
                for (const char c : entry.path().filename().string() + " ") bytes.push_back(static_cast<unsigned char>(c));
            }
            break;
        case Op::LOCK:
            if (lock == NO_HANDLE) lock = OpenToLock(path);
            error = lock == NO_HANDLE ? LastError() : TryLock(lock);
            break;
        case Op::OPEN_UNTIL: {
            Openings openings;
            if (!OpenUntil(path, request.offset != 0, openings)) return 7;
            reply.size = openings.longest_refusal_us;
            for (const auto& [result, count] : openings.results) {
                const uint64_t pair[]{result, count};
                const auto* const from{reinterpret_cast<const unsigned char*>(pair)};
                bytes.insert(bytes.end(), from, from + sizeof(pair));
            }
            break;
        }
        }
        reply.error = uint32_t(error);
        reply.length = uint32_t(bytes.size());
        if (!PipeWrite(pipe, &reply, sizeof(reply)) || !PipeWrite(pipe, bytes.data(), reply.length)) return 5;
    }
    return 0;
}

//! The path of this program, to start it again.
fs::path g_program;

//! Another process, which works on the file at `path`. A step that fails there ends this program,
//! except for the ones whose name starts with Try.
class Other
{
public:
    explicit Other(const fs::path& path)
    {
        Start(path);
        Log(Name() + ": started");
    }
    ~Other()
    {
        // It ends when its pipe does.
        CloseHandleOf(m_pipe);
        Wait();
    }
    Other(const Other&) = delete;
    Other& operator=(const Other&) = delete;

    Error TryOpen(bool share_writes = true) { return Ask(Op::OPEN, share_writes).error; }
    Error TryTakeLock() { return Ask(Op::LOCK).error; }
    void Open() { Must(Op::OPEN, /*offset=*/true); }
    uint64_t Size() { return Must(Op::SIZE).size; }
    Bytes Read(uint64_t offset, size_t length) { return Must(Op::READ, offset, length).bytes; }
    void Map(uint64_t section = 0, size_t view = 0) { Must(Op::MAP, section, view); }
    Bytes ReadMapped(uint64_t offset, size_t length) { return Must(Op::READ_MAPPED, offset, length).bytes; }
    void Unmap() { Must(Op::UNMAP); }
    void Close() { Must(Op::CLOSE); }
    std::string List()
    {
        const Bytes names{Must(Op::LIST).bytes};
        return {names.begin(), names.end()};
    }
    //! Have it open the file again and again, until it is there or until it is not. This returns at
    //! once; FinishOpening() waits for the end, and adds what came of it to `openings`.
    void StartOpening(bool until_there) { Send(Op::OPEN_UNTIL, until_there, 0, Name() + ": open again and again"); }
    void FinishOpening(Openings& openings)
    {
        ReplyHeader header;
        const Reply reply{Receive(header, Name() + ": open again and again")};
        for (size_t at{0}; at < reply.bytes.size(); at += 2 * sizeof(uint64_t)) {
            uint64_t pair[2];
            std::memcpy(pair, reply.bytes.data() + at, sizeof(pair));
            openings.results[Error(pair[0])] += pair[1];
        }
        openings.longest_refusal_us = std::max(openings.longest_refusal_us, reply.size);
    }

#ifdef _WIN32
    std::string Name() const { return "process " + std::to_string(m_process.dwProcessId); }

    //! End it with no chance to clean up, and return once it is gone.
    void Kill()
    {
        if (!::TerminateProcess(m_process.hProcess, 9)) Die("TerminateProcess", LastError());
        Wait();
        Log(Name() + ": killed, and gone");
    }

private:
    Handle m_pipe{NO_HANDLE};
    PROCESS_INFORMATION m_process{};
    bool m_gone{false};

    void Start(const fs::path& path)
    {
        static int count{0};
        const std::string name{"\\\\.\\pipe\\file_assumptions_" + std::to_string(::GetCurrentProcessId()) + "_" + std::to_string(count++)};
        m_pipe = ::CreateNamedPipeA(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 1 << 16, 1 << 16, 0, nullptr);
        if (m_pipe == NO_HANDLE) Die("CreateNamedPipe", LastError());
        std::wstring command{L"\"" + g_program.wstring() + L"\" --other " + fs::path{name}.wstring() + L" \"" + path.wstring() + L"\""};
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        if (!::CreateProcessW(g_program.c_str(), command.data(), nullptr, nullptr, /*bInheritHandles=*/FALSE, 0, nullptr, nullptr, &startup, &m_process)) {
            Die("CreateProcess", LastError());
        }
        if (!::ConnectNamedPipe(m_pipe, nullptr) && LastError() != ERROR_PIPE_CONNECTED) Die("ConnectNamedPipe", LastError());
    }
    void Wait()
    {
        if (m_gone) return;
        ::WaitForSingleObject(m_process.hProcess, INFINITE);
        ::CloseHandle(m_process.hThread);
        ::CloseHandle(m_process.hProcess);
        m_gone = true;
    }
#else
    std::string Name() const { return "process " + std::to_string(m_pid); }

    //! End it with no chance to clean up, and return once it is gone.
    void Kill()
    {
        if (::kill(m_pid, SIGKILL) != 0) Die("kill", LastError());
        Wait();
        Log(Name() + ": killed, and gone");
    }

    //! Have it read a byte through its mapping. Returns the signal that ended it, or 0 if it lives.
    int SignalFromReadMapped(uint64_t offset)
    {
        const Request request{Op::READ_MAPPED, 1, offset};
        ReplyHeader header;
        unsigned char byte;
        if (!PipeWrite(m_pipe, &request, sizeof(request))) Die(Name() + ": no request", LastError());
        if (PipeRead(m_pipe, &header, sizeof(header)) && PipeRead(m_pipe, &byte, 1)) {
            Log(Name() + ": read mapped 1 byte at " + std::to_string(offset) + " -> " + std::to_string(byte));
            return 0;
        }
        Wait();
        const int signal{WIFSIGNALED(m_status) ? WTERMSIG(m_status) : 0};
        Log(Name() + ": read mapped 1 byte at " + std::to_string(offset) + " -> gone, by signal " + std::to_string(signal));
        return signal;
    }

private:
    Handle m_pipe{NO_HANDLE};
    pid_t m_pid{-1};
    int m_status{0};
    bool m_gone{false};

    void Start(const fs::path& path)
    {
        int ends[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM, 0, ends) != 0) Die("socketpair", LastError());
        const std::string pipe{std::to_string(ends[1])};
        m_pid = ::fork();
        if (m_pid < 0) Die("fork", LastError());
        if (m_pid == 0) {
            for (int fd{3}; fd < 1024; ++fd) {
                if (fd != ends[1]) ::close(fd);
            }
            ::execl(g_program.c_str(), g_program.c_str(), "--other", pipe.c_str(), path.c_str(), static_cast<char*>(nullptr));
            ::_exit(6);
        }
        ::close(ends[1]);
        m_pipe = ends[0];
    }
    void Wait()
    {
        if (m_gone) return;
        while (::waitpid(m_pid, &m_status, 0) == -1 && errno == EINTR) {}
        m_gone = true;
    }
#endif

    struct Reply {
        Error error;
        uint64_t size;
        Bytes bytes;
    };

    void Send(Op op, uint64_t offset, size_t length, const std::string& step)
    {
        const Request request{op, uint32_t(length), offset};
        if (!PipeWrite(m_pipe, &request, sizeof(request))) Die(step + ": no request", LastError());
    }

    Reply Receive(ReplyHeader& header, const std::string& step)
    {
        if (!PipeRead(m_pipe, &header, sizeof(header))) Die(step + ": no reply", LastError());
        Reply reply{header.error, header.size, Bytes(header.length)};
        if (!PipeRead(m_pipe, reply.bytes.data(), header.length)) Die(step + ": reply cut short", LastError());
        return reply;
    }

    Reply Ask(Op op, uint64_t offset = 0, size_t length = 0)
    {
        std::string step{Name() + ": " + OP_NAMES[uint32_t(op)]};
        const bool reads{op == Op::READ || op == Op::READ_MAPPED};
        if (reads) step += " " + std::to_string(length) + " bytes at " + std::to_string(offset);
        if (op == Op::MAP) step += (offset || length) ? " (section " + std::to_string(offset) + ", view " + std::to_string(length) + ")" : " (all of it)";
        if (op == Op::OPEN && !offset) step += " (without FILE_SHARE_WRITE)";
        Send(op, offset, length, step);
        ReplyHeader header;
        const Reply reply{Receive(header, step)};

        std::string result{header.error ? ErrorString(header.error) : "done"};
        if (!header.error && op == Op::SIZE) result = std::to_string(header.size);
        if (!header.error && reads) result = std::to_string(header.length) + " bytes";
        if (!header.error && op == Op::LIST) result = std::string{reply.bytes.begin(), reply.bytes.end()};
        if (header.reached_end) result += ", end of file as " + (header.end_error ? ErrorString(header.end_error) : "a read of 0 bytes");
        Log(step + " -> " + result);
        return reply;
    }

    Reply Must(Op op, uint64_t offset = 0, size_t length = 0)
    {
        Reply reply{Ask(op, offset, length)};
        if (reply.error) Die(Name() + ": " + OP_NAMES[uint32_t(op)], reply.error);
        return reply;
    }
};

// ---- This process, the writer ----

//! The bytes a file is made with, by offset, and other bytes for the same offsets.
Bytes Old(uint64_t offset, size_t length)
{
    Bytes bytes(length);
    for (size_t i{0}; i < length; ++i) bytes[i] = static_cast<unsigned char>((offset + i) % 251);
    return bytes;
}

Bytes New(uint64_t offset, size_t length)
{
    Bytes bytes{Old(offset, length)};
    for (auto& byte : bytes) byte = static_cast<unsigned char>(~byte);
    return bytes;
}

Bytes operator+(Bytes a, const Bytes& b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

std::FILE* Open(const fs::path& path, const char* mode)
{
    std::FILE* const file{std::fopen(path.string().c_str(), mode)};
    if (!file) Die("fopen " + path.string(), LastError());
    return file;
}

void Write(std::FILE* file, const Bytes& bytes)
{
    const long at{std::ftell(file)};
    if (std::fwrite(bytes.data(), 1, bytes.size(), file) != bytes.size()) Die("fwrite", LastError());
    Log("writer: write " + std::to_string(bytes.size()) + " bytes at " + std::to_string(at) + " -> done");
}

void Flush(std::FILE* file)
{
    if (std::fflush(file) != 0) Die("fflush", LastError());
    Log("writer: flush, no sync -> done");
}

void Seek(std::FILE* file, uint64_t offset)
{
    if (std::fseek(file, long(offset), SEEK_SET) != 0) Die("fseek", LastError());
}

void Make(const fs::path& path, size_t size)
{
    std::FILE* const file{Open(path, "wb")};
    Write(file, Old(0, size));
    if (std::fclose(file) != 0) Die("fclose", LastError());
}

Error Truncate(std::FILE* file, uint64_t size)
{
    Error error{0};
    const int result{TruncateCall(file, size, error)};
    Log("writer: truncate to " + std::to_string(size) + " -> " + std::to_string(result) + ", " + ErrorString(error));
    if (result == 0) return 0;
    // A failure with no error of the system must not pass for a success.
    return error ? error : std::numeric_limits<uint32_t>::max();
}

Error Remove(const fs::path& path)
{
    std::error_code error;
    const bool removed{fs::remove(path, error)};
    Log("writer: remove -> " + std::string{removed ? "removed" : "not removed"} + ", " + ErrorString(Error(error.value())));
    if (removed) return 0;
    // Not removed with no error means that there was no file, which must not pass for a success.
    return error ? Error(error.value()) : NOT_FOUND;
}

//! Whether it worked. The error is only shown: MinGW's library gives one of C, not of Windows.
bool Rename(const fs::path& from, const fs::path& to)
{
    std::error_code error;
    fs::rename(from, to, error);
    Log("writer: rename -> " + (error ? std::string{error.category().name()} + " error " + std::to_string(error.value()) + ": " + error.message() : "no error"));
    return !error;
}

// ---- The tests ----

// Why: readers get new data as soon as the writer flushes, with no wait for the slow sync.
// Assumed: flushed bytes are visible to every process at once, through a handle it had open before
// and through a new one. Before the flush they are not.
void FlushedBytesAreVisible(const fs::path& path)
{
    Title("flushed bytes are visible to other processes before a sync");
    Make(path, 200);
    Other reader{path};
    reader.Open();
    std::FILE* const file{Open(path, "rb+")};
    Seek(file, 200);
    Write(file, New(200, 50));
    CheckSize(reader.Size(), 200, "before the flush: the reader does not see the new bytes");
    Flush(file);
    CheckSize(reader.Size(), 250, "after the flush: the reader sees the new size");
    CheckBytes(reader.Read(0, 300), Old(0, 200) + New(200, 50), 0, "and the new bytes");
    Other later{path};
    CheckError(later.TryOpen(), 0, "a reader can open the file while the writer has it open");
    CheckBytes(later.Read(0, 300), Old(0, 200) + New(200, 50), 0, "and it sees the new bytes too");
    std::fclose(file);
}

// Why: after a crash, the writer cuts off what lies behind the last good byte. Readers may have the
// file open then.
// Assumed: the truncate works, the readers see the cut at once, and what is appended after it
// starts right at the cut, with no old bytes behind it.
void TruncateWhileOpen(const fs::path& path, size_t total, size_t keep)
{
    Title("truncate while a reader has the file open: " + std::to_string(total) + " to " + std::to_string(keep) + " bytes");
    Make(path, total);
    Other reader{path};
    reader.Open();
    CheckBytes(reader.Read(0, total + 1), Old(0, total), 0, "before: the reader reads the whole file");

    std::FILE* const file{Open(path, "rb+")};
    Seek(file, keep);
    CheckError(Truncate(file, keep), 0, "the truncate works");
    CheckSize(reader.Size(), keep, "the reader sees the new size");
    CheckBytes(reader.Read(keep, total - keep), {}, keep, "it reads none of the bytes cut off");
    CheckBytes(reader.Read(0, total), Old(0, keep), 0, "it reads the bytes kept, unchanged");
    CheckError(Sync(file), 0, "the sync after it works");

    // Fewer bytes than were cut off, so that old ones would show behind them.
    const size_t more{(total - keep) / 2};
    Write(file, New(keep, more));
    Flush(file);
    CheckSize(reader.Size(), keep + more, "the file grows by the bytes appended, and no more");
    CheckBytes(reader.Read(0, total), Old(0, keep) + New(keep, more), 0, "the reader reads the bytes kept, then the ones appended");
    std::fclose(file);
}

// Why: a reader may map the file instead of reading it. The writer should know what that does to a
// truncate, and the reader what a truncate does to it.
// Assumed on Windows: the truncate is refused, and nothing changes. The mapping is the cause: the
// same call works once it is gone, with the file still open.
// Assumed elsewhere: the truncate works, and it is the reader that has to watch out. The bytes kept
// stay readable, the rest of the last page reads as zeros, and a page further on kills the reader.
void TruncateWhileMapped(const fs::path& path, size_t total, size_t keep)
{
    Title("truncate while a reader has the file mapped: " + std::to_string(total) + " to " + std::to_string(keep) + " bytes");
    Make(path, total);
    Other reader{path};
    reader.Open();
    reader.Map();
    CheckBytes(reader.ReadMapped(0, total), Old(0, total), 0, "before: the reader sees the whole file through its mapping");
    std::FILE* const file{Open(path, "rb+")};
#ifdef _WIN32
    CheckError(Truncate(file, keep), ERROR_USER_MAPPED_FILE, "the truncate is refused");
    CheckSize(reader.Size(), total, "the file has the size it had");
    CheckBytes(reader.Read(0, total), Old(0, total), 0, "and the bytes it had");
    reader.Unmap();
    CheckError(Truncate(file, keep), 0, "without the mapping, the same call works");
    CheckSize(reader.Size(), keep, "the reader sees the new size");
#else
    CheckError(Truncate(file, keep), 0, "the truncate works");
    CheckSize(reader.Size(), keep, "the reader sees the new size");
    CheckBytes(reader.ReadMapped(0, keep), Old(0, keep), 0, "the bytes kept are still there through the mapping");
    const size_t page{size_t(::sysconf(_SC_PAGESIZE))};
    const size_t page_end{(keep + page - 1) / page * page};
    Log("a page is " + std::to_string(page) + " bytes, and the last one kept ends at " + std::to_string(page_end));
    const size_t rest{std::min(page_end, total) - keep};
    CheckBytes(reader.ReadMapped(keep, rest), Bytes(rest), keep, "the bytes cut off in the last page read as zeros");
    if (page_end < total) {
        const int signal{reader.SignalFromReadMapped(page_end)};
        Check(signal == SIGBUS, "reading the next page kills the reader with SIGBUS [signal " + std::to_string(signal) + "; SIGBUS is " + std::to_string(SIGBUS) + "]");
    }
#endif
    std::fclose(file);
}

#ifdef _WIN32
// Why: a reader could map only the part of the file it knows is good. Would that let the writer
// truncate behind it?
// Assumed: nothing. This only shows what Windows does.
void TruncateBehindMapping(const fs::path& path, size_t total, size_t keep)
{
    for (const bool whole_section : {true, false}) {
        Title("truncate behind the part a reader looks at, with " + std::string{whole_section ? "all of the file" : "only that part"} + " mapped: " + std::to_string(total) + " to " + std::to_string(keep) + " bytes");
        Make(path, total);
        Other reader{path};
        reader.Open();
        reader.Map(whole_section ? 0 : keep, keep);
        std::FILE* const file{Open(path, "rb+")};
        const Error error{Truncate(file, keep)};
        Seen("the truncate " + std::string{error ? "is refused" : "works"} + " [" + ErrorString(error) + "]");
        CheckSize(reader.Size(), error ? total : keep, "the file has the size that goes with that");
        CheckBytes(reader.ReadMapped(0, keep), Old(0, keep), 0, "the reader still sees its part");
        std::fclose(file);
    }
}
#endif

// Why: most bytes a crash leaves behind are not cut off, but written over by the next write. That
// has to work whatever readers do with the file.
// Assumed: writing over bytes works while a reader has them mapped, and the reader sees the new
// bytes both ways, by reading and through its mapping.
void WriteOverWhileMapped(const fs::path& path, size_t total, size_t keep)
{
    Title("write over bytes a reader has mapped: " + std::to_string(total) + " bytes, from " + std::to_string(keep));
    Make(path, total);
    Other reader{path};
    reader.Open();
    reader.Map();
    CheckBytes(reader.ReadMapped(0, total), Old(0, total), 0, "before: the reader sees the old bytes through its mapping");
    const size_t more{(total - keep) / 2};
    std::FILE* const file{Open(path, "rb+")};
    Seek(file, keep);
    Write(file, New(keep, more));
    Flush(file);
    const Bytes expected{Old(0, keep) + New(keep, more) + Old(keep + more, total - keep - more)};
    CheckBytes(reader.Read(0, total), expected, 0, "the reader reads the new bytes");
    CheckBytes(reader.ReadMapped(0, total), expected, 0, "and sees them through its mapping");
    std::fclose(file);
}

#ifdef _WIN32
//! Open a file as the writer does, and close it again.
Error TryOpenToWrite(const fs::path& path)
{
    _doserrno = 0;
    std::FILE* const file{std::fopen(path.string().c_str(), "rb+")};
    const Error error{file ? 0 : _doserrno};
    Log("writer: open to write -> " + (file ? "done" : ErrorString(error)));
    if (file) {
        std::fclose(file);
        return 0;
    }
    // A failure with no error of the system must not pass for a success.
    return error ? error : std::numeric_limits<uint32_t>::max();
}

// Why: we tell authors of readers to open the file with FILE_SHARE_WRITE on Windows.
// Assumed: a reader that does not keeps the writer from opening the file until it closes it. If the
// writer was first, it is the reader that cannot open it.
void OpenWithoutSharingWrites(const fs::path& path)
{
    Title("open a file to read without FILE_SHARE_WRITE");
    Make(path, 100);
    Other first{path};
    CheckError(first.TryOpen(/*share_writes=*/false), 0, "a reader can open it that way");
    CheckError(TryOpenToWrite(path), ERROR_SHARING_VIOLATION, "the writer cannot open the file then");
    first.Close();
    CheckError(TryOpenToWrite(path), 0, "once that reader closed it, the same call works");

    std::FILE* const file{Open(path, "rb+")};
    Other second{path};
    CheckError(second.TryOpen(/*share_writes=*/false), ERROR_SHARING_VIOLATION, "with the writer first, the reader cannot open it");
    CheckError(second.TryOpen(), 0, "with FILE_SHARE_WRITE, the same reader can");
    std::fclose(file);
}
#endif

// Why: the writer removes a file it no longer needs, and a reader may still be reading it.
// Assumed on Windows: the remove is refused while any reader has the file open, so it has to be
// tried again later. It works once the last one closed it.
// Assumed elsewhere: the remove works at once. The reader keeps the whole file until it closes it,
// and nobody else can open it.
void RemoveWhileOpen(const fs::path& path)
{
    Title("remove a file while a reader has it open");
    Make(path, 100);
    Other reader{path};
    reader.Open();
#ifdef _WIN32
    Other second{path};
    second.Open();
    CheckError(Remove(path), ERROR_SHARING_VIOLATION, "the remove is refused");
    CheckBytes(reader.Read(0, 101), Old(0, 100), 0, "the reader still reads the file");
    second.Close();
    CheckError(Remove(path), ERROR_SHARING_VIOLATION, "one reader that still has it open is enough");
    reader.Close();
    CheckError(Remove(path), 0, "once that one closed it, the same call works");
#else
    CheckError(Remove(path), 0, "the remove works");
    CheckSize(reader.Size(), 100, "the reader still sees the size of the file");
    CheckBytes(reader.Read(0, 101), Old(0, 100), 0, "and still reads all of it");
    Other later{path};
    CheckError(later.TryOpen(), NOT_FOUND, "another reader does not find it");
#endif
    Check(!fs::exists(path), "the file is gone");
}

// Why: a new file is written under a temporary name, and gets its real name once it is complete, so
// a reader never finds half a file under the real name.
// Assumed: after the writer closes the file, the rename works, and other processes see the new name
// and not the old one, with the whole file behind it. On Windows the rename is refused before the
// writer closes the file.
void RenameIntoPlace(const fs::path& dir)
{
    Title("rename a complete file into place");
    fs::create_directory(dir);
    const fs::path temporary{dir / "data.tmp"};
    const fs::path name{dir / "data"};
    Other reader{name};
    std::FILE* const file{Open(temporary, "wb")};
    Write(file, Old(0, 100));
    CheckError(Sync(file), 0, "the sync of the new file works");
    CheckError(reader.TryOpen(), NOT_FOUND, "before the rename: a reader does not find the file");
#ifdef _WIN32
    const Error refused{::MoveFileExW(temporary.c_str(), name.c_str(), MOVEFILE_REPLACE_EXISTING) ? 0 : LastError()};
    CheckError(refused, ERROR_SHARING_VIOLATION, "Windows refuses the rename while the writer has the file open");
    Check(!Rename(temporary, name), "and the library reports that it failed");
#endif
    if (std::fclose(file) != 0) Die("fclose", LastError());
    Check(Rename(temporary, name), "the rename works once the file is closed");
    const std::string names{reader.List()};
    Check(names == "data ", "the reader finds the new name in the directory, and only that one [" + names + "]");
    CheckError(reader.TryOpen(), 0, "it opens the file under that name");
    CheckBytes(reader.Read(0, 101), Old(0, 100), 0, "and reads all of it");
}

//! How often a race is run. Its moment is short, so most rounds miss it.
constexpr int ROUNDS{3000};

//! Give the other process time to be in the middle of its tries, not always the same.
void WaitForTries(int round)
{
    const auto until{std::chrono::steady_clock::now() + std::chrono::microseconds{200 + round % 100}};
    while (std::chrono::steady_clock::now() < until) {}
}

//! Make a small file, without a line in the log.
void MakeQuietly(const fs::path& path)
{
    std::FILE* const file{Open(path, "wb")};
    if (std::fputc('x', file) == EOF || std::fclose(file) != 0) Die("write " + path.string(), LastError());
}

//! Remove a file, again and again while that is refused. Returns how often it was.
uint64_t RemoveQuietly(const fs::path& path)
{
    const auto start{std::chrono::steady_clock::now()};
    for (uint64_t refused{0};; ++refused) {
        std::error_code error;
        if (fs::remove(path, error)) return refused;
        if (!error) Die("remove: there is no file", NOT_FOUND);
        if (std::chrono::steady_clock::now() - start > std::chrono::seconds{5}) Die("remove", Error(error.value()));
    }
}

void ReportOpenings(const Openings& openings)
{
    uint64_t others{0};
    for (const auto& [result, count] : openings.results) {
        if (result == 0) {
            Log("opened: " + std::to_string(count) + " times");
        } else if (result == NOT_FOUND) {
            Log("not found: " + std::to_string(count) + " times");
        } else {
            others += count;
            Seen(ErrorString(result) + ": " + std::to_string(count) + " times");
        }
    }
#ifdef _WIN32
    if (others == 0) {
        Seen("no other error");
    } else {
        Seen("such errors lasted " + std::to_string(openings.longest_refusal_us) + " us at most, and then the file was there or not");
    }
#else
    Check(others == 0, "the file is opened or not found, and there is no other error");
#endif
}

// Why: a reader may open a file at the very moment it gets its name. It should know which errors
// mean that it has to try again.
// Assumed on Windows: nothing but that it can open the file soon after. The errors are only shown;
// a run without any does not mean that there are none.
// Assumed elsewhere: the file is either not found or opened.
void OpenDuringRename(const fs::path& path)
{
    Title("open a file while it is renamed into place, " + std::to_string(ROUNDS) + " times");
    const fs::path temporary{path.string() + ".tmp"};
    Other reader{path};
    Openings openings;
    for (int round{0}; round < ROUNDS; ++round) {
        MakeQuietly(temporary);
        reader.StartOpening(/*until_there=*/true);
        WaitForTries(round);
        std::error_code error;
        fs::rename(temporary, path, error);
        if (error) Die("rename: " + error.message(), Error(error.value()));
        reader.FinishOpening(openings);
        RemoveQuietly(path);
    }
    ReportOpenings(openings);
    Check(openings.results[0] == uint64_t(ROUNDS), "the reader opened the file in every round");
}

// Why: a reader may open a file at the very moment it is removed, which must not look like a fault
// of the file.
// Assumed on Windows: nothing but that the file is not found soon after. The errors are only shown;
// a run without any does not mean that there are none.
// Assumed elsewhere: the file is either opened or not found.
void OpenDuringRemove(const fs::path& path)
{
    Title("open a file while it is removed, " + std::to_string(ROUNDS) + " times");
    Other reader{path};
    Openings openings;
    uint64_t refused{0};
    for (int round{0}; round < ROUNDS; ++round) {
        MakeQuietly(path);
        reader.StartOpening(/*until_there=*/false);
        WaitForTries(round);
        refused += RemoveQuietly(path);
        reader.FinishOpening(openings);
    }
    Log("the remove was refused " + std::to_string(refused) + " times, and tried again");
    ReportOpenings(openings);
    Check(openings.results[NOT_FOUND] == uint64_t(ROUNDS), "the reader found the file gone in every round");
}

#ifdef _WIN32
//! Open a file the way a rename or a remove does: to delete it, sharing everything.
Handle OpenToDelete(const fs::path& path)
{
    const Handle file{::CreateFileW(path.c_str(), DELETE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    if (file == NO_HANDLE) Die("open to delete", LastError());
    return file;
}

// Why: the races above hit the moment only by luck. Here a rename and a remove are stopped halfway,
// after the change is made and before their handle is closed.
// Assumed for a rename: the new name is there already, but a reader that does not share deletes is
// refused until the handle is closed.
// Assumed for a remove: the file is not found once the handle is closed. The error before that is
// only shown.
void OpenHalfwayThroughRenameAndRemove(const fs::path& dir)
{
    Title("open a file halfway through its rename, and halfway through its remove");
    fs::create_directory(dir);
    const fs::path temporary{dir / "data.tmp"};
    const fs::path name{dir / "data"};
    Make(temporary, 100);
    Other reader{name};

    Handle file{OpenToDelete(temporary)};
    const std::wstring target{name.wstring()};
    Bytes buffer(sizeof(FILE_RENAME_INFO) + target.size() * sizeof(wchar_t));
    auto* const rename{reinterpret_cast<FILE_RENAME_INFO*>(buffer.data())};
    rename->FileNameLength = static_cast<DWORD>(target.size() * sizeof(wchar_t));
    std::memcpy(rename->FileName, target.c_str(), target.size() * sizeof(wchar_t));
    if (!::SetFileInformationByHandle(file, FileRenameInfo, rename, static_cast<DWORD>(buffer.size()))) Die("rename by handle", LastError());
    Log("writer: rename, handle still open -> done");
    const std::string names{reader.List()};
    Check(names == "data ", "the reader finds the new name in the directory [" + names + "]");
    CheckError(reader.TryOpen(), ERROR_SHARING_VIOLATION, "it cannot open the file yet");
    CloseHandleOf(file);
    CheckError(reader.TryOpen(), 0, "once the handle is closed, the same call works");
    reader.Close();

    file = OpenToDelete(name);
    FILE_DISPOSITION_INFO disposition{};
    disposition.DeleteFile = TRUE;
    if (!::SetFileInformationByHandle(file, FileDispositionInfo, &disposition, sizeof(disposition))) Die("remove by handle", LastError());
    Log("writer: remove, handle still open -> done");
    Seen("halfway through the remove, the open gives " + ErrorString(reader.TryOpen()));
    CloseHandleOf(file);
    CheckError(reader.TryOpen(), NOT_FOUND, "once the handle is closed, the file is not found");
}
#endif

// Why: only one process may write at a time, and a lock on a file keeps others out. After a crash,
// the next start must get the lock without anyone cleaning up.
// Assumed: a held lock is refused to other processes at once, with no wait. When its holder is
// killed, the system lets go of the lock. How soon is only shown: a restart right after a crash may
// have to wait for it.
void LockOfAKilledProcess(const fs::path& path)
{
    Title("a lock keeps other processes out, and goes when its holder is killed");
    Make(path, 0);
    Other holder{path};
    CheckError(holder.TryTakeLock(), 0, "a process takes the lock");
    const Handle file{OpenToLock(path)};
    if (file == NO_HANDLE) Die("open to lock", LastError());
    const auto asked{std::chrono::steady_clock::now()};
    const Error refused{TryLock(file)};
    const std::chrono::duration<double, std::milli> answered{std::chrono::steady_clock::now() - asked};
    Check(IsHeldByAnother(refused), "the lock is refused while that process has it [" + ErrorString(refused) + "]");
    Check(answered.count() < 1000, "with no wait [" + std::to_string(answered.count()) + " ms]");

    holder.Kill();
    const auto gone{std::chrono::steady_clock::now()};
    int tries{1};
    Error error{TryLock(file)};
    std::chrono::duration<double, std::milli> waited{std::chrono::steady_clock::now() - gone};
    while (IsHeldByAnother(error) && waited.count() < 30'000) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
        ++tries;
        error = TryLock(file);
        waited = std::chrono::steady_clock::now() - gone;
    }
    CheckError(error, 0, "the lock is free after its holder was killed");
    Seen("it was free at try " + std::to_string(tries) + ", " + std::to_string(waited.count()) + " ms after the process was gone");
    Other another{path};
    const Error kept_out{another.TryTakeLock()};
    Check(IsHeldByAnother(kept_out), "the lock is really held again: another process is refused [" + ErrorString(kept_out) + "]");
    CloseHandleOf(file);
}

// Why: all of this can differ between file systems, so a result only counts for the one it ran on.
std::string FileSystem(const fs::path& dir)
{
#ifdef _WIN32
    wchar_t root[MAX_PATH + 1];
    wchar_t name[MAX_PATH + 1];
    if (!::GetVolumePathNameW(dir.c_str(), root, MAX_PATH + 1)) Die("GetVolumePathName", LastError());
    if (!::GetVolumeInformationW(root, nullptr, 0, nullptr, nullptr, nullptr, name, MAX_PATH + 1)) Die("GetVolumeInformation", LastError());
    return fs::path{name}.string();
#else
    struct statfs info{};
    if (::statfs(dir.c_str(), &info) != 0) Die("statfs", LastError());
#ifdef __APPLE__
    return info.f_fstypename;
#else
    // ext2, ext3 and ext4 share this number.
    if (info.f_type == 0xEF53) return "ext";
    return "type " + std::to_string(info.f_type);
#endif
#endif
}
} // namespace

int main(int argc, char** argv)
{
    if (argc == 4 && std::string{argv[1]} == "--other") {
#ifdef _WIN32
        const Handle pipe{::CreateFileA(argv[2], GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr)};
        if (pipe == NO_HANDLE) return 3;
#else
        const Handle pipe{std::atoi(argv[2])};
#endif
        return RunOther(pipe, argv[3]);
    }

#ifdef _WIN32
    wchar_t program[MAX_PATH];
    const DWORD length{::GetModuleFileNameW(nullptr, program, MAX_PATH)};
    if (length == 0 || length == MAX_PATH) Die("GetModuleFileName", LastError());
    g_program = program;
    const std::string id{std::to_string(::GetCurrentProcessId())};
#else
    g_program = fs::absolute(argv[0]);
    const std::string id{std::to_string(::getpid())};
#endif
#ifdef _MSC_VER
    Log("built with MSVC " + std::to_string(_MSC_FULL_VER));
#else
    Log("built with " + std::string{__VERSION__});
#endif

    const fs::path dir{fs::absolute(argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path()) / ("file_assumptions_" + id)};
    fs::create_directory(dir);
    const std::string file_system{FileSystem(dir)};
    Log("working in " + dir.string() + ", on " + file_system);
    if (argc > 2) Check(file_system == argv[2], "the file system is the one asked for [" + file_system + "]");

    // Each with a small file too: NTFS, for one, keeps those apart from the others.
    FlushedBytesAreVisible(dir / "flushed");
    for (const auto& [total, keep] : {std::pair<size_t, size_t>{300, 200}, std::pair<size_t, size_t>{3'000'000, 1'000'001}}) {
        const std::string size{std::to_string(total)};
        TruncateWhileOpen(dir / ("open_" + size), total, keep);
        TruncateWhileMapped(dir / ("mapped_" + size), total, keep);
#ifdef _WIN32
        TruncateBehindMapping(dir / ("behind_" + size), total, keep);
#endif
        WriteOverWhileMapped(dir / ("over_" + size), total, keep);
    }
#ifdef _WIN32
    OpenWithoutSharingWrites(dir / "not_shared");
#endif
    RemoveWhileOpen(dir / "removed");
    RenameIntoPlace(dir / "renamed");
    OpenDuringRename(dir / "race_rename");
    OpenDuringRemove(dir / "race_remove");
#ifdef _WIN32
    OpenHalfwayThroughRenameAndRemove(dir / "halfway");
#endif
    LockOfAKilledProcess(dir / "lock");

    std::error_code error;
    fs::remove_all(dir, error);
    std::printf("\n%s: %d ok, %d failed\n", g_failed == 0 ? "PASSED" : "FAILED", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
