// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/blocktreefiles.h>

#include <tinyformat.h>
#include <util/byte_units.h>
#include <util/check.h>
#include <util/expected.h>
#include <util/strencodings.h>
#include <util/syserror.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <functional>
#include <limits>
#include <span>
#include <string_view>
#include <system_error>
#include <utility>

#ifdef WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace kernel {
namespace {
constexpr std::string_view RECORDS_PREFIX{"records."};
constexpr std::string_view TEMPORARY_SUFFIX{".tmp"};
//! How much of a records file is read at a time.
constexpr size_t READ_CHUNK{1_MiB};

//! The number of `name`, if it is records.<number>.
std::optional<uint64_t> RecordsNumber(std::string_view name)
{
    if (!name.starts_with(RECORDS_PREFIX)) return std::nullopt;
    name.remove_prefix(RECORDS_PREFIX.size());
    // No leading zeros: each number has one name, the one RecordsName() gives.
    if (name.empty() || (name.size() > 1 && name.front() == '0')) return std::nullopt;
    return ToIntegral<uint64_t>(name);
}

//! The numbers that `number` reads from the names of the files in `dir`, highest first.
template <typename Number>
std::vector<uint64_t> List(const fs::path& dir, Number number)
{
    std::vector<uint64_t> numbers;
    std::error_code error;
    for (fs::directory_iterator it{dir, error}; !error && it != fs::directory_iterator{}; it.increment(error)) {
        if (const auto n{number(fs::PathToString(it->path().filename()))}) numbers.push_back(*n);
    }
    if (error) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be listed: %s", fs::PathToString(dir), error.message())};
    std::ranges::sort(numbers, std::greater{});
    return numbers;
}
} // namespace

std::string RecordsName(uint64_t number)
{
    return strprintf("%s%u", RECORDS_PREFIX, number);
}

std::string TemporaryName(uint64_t number)
{
    return strprintf("%s%u%s", RECORDS_PREFIX, number, TEMPORARY_SUFFIX);
}

std::vector<uint64_t> ListRecordsFiles(const fs::path& dir)
{
    return List(dir, RecordsNumber);
}

std::vector<uint64_t> ListTemporaryFiles(const fs::path& dir)
{
    return List(dir, [](std::string_view name) -> std::optional<uint64_t> {
        if (!name.ends_with(TEMPORARY_SUFFIX)) return std::nullopt;
        name.remove_suffix(TEMPORARY_SUFFIX.size());
        return RecordsNumber(name);
    });
}

BlockTreeStoreError CorruptError(uint64_t number, const std::string& why)
{
    return BlockTreeStoreError{strprintf("block tree store: %s is corrupt: %s", RecordsName(number), why)};
}

class BlockTreeRecordsReader::File
{
public:
#ifdef WIN32
    File(HANDLE handle, std::string name) : m_handle{handle}, m_name{std::move(name)} {}
    ~File() { ::CloseHandle(m_handle); }
#else
    File(int fd, std::string name) : m_fd{fd}, m_name{std::move(name)} {}
    ~File() { ::close(m_fd); }
#endif
    File(const File&) = delete;
    File& operator=(const File&) = delete;

    //! Read up to `into.size()` bytes starting at `offset`, stopping at EOF. Returns the number of
    //! bytes read. Throws BlockTreeStoreError if the file cannot be read.
    size_t ReadAt(uint64_t offset, std::span<std::byte> into) const;
    //! Throws BlockTreeStoreError if the size cannot be read.
    uint64_t Size() const;

private:
#ifdef WIN32
    const HANDLE m_handle;
#else
    const int m_fd;
#endif
    const std::string m_name;
};

#ifdef WIN32
size_t BlockTreeRecordsReader::File::ReadAt(uint64_t offset, std::span<std::byte> into) const
{
    size_t total{0};
    while (total < into.size()) {
        const uint64_t at{offset + total};
        const auto rest{into.subspan(total)};
        const DWORD chunk{static_cast<DWORD>(std::min<size_t>(rest.size(), std::numeric_limits<DWORD>::max()))};
        // The handle is synchronous: OVERLAPPED only gives the offset to read at.
        OVERLAPPED overlapped{};
        overlapped.Offset = static_cast<DWORD>(at);
        overlapped.OffsetHigh = static_cast<DWORD>(at >> 32);
        DWORD got{0};
        if (!::ReadFile(m_handle, rest.data(), chunk, &got, &overlapped)) {
            const DWORD err{::GetLastError()};
            if (err == ERROR_HANDLE_EOF) break;
            throw BlockTreeStoreError{strprintf("block tree store: %s cannot be read at offset %u: %s", m_name, at, Win32ErrorString(int(err)))};
        }
        if (got == 0) break;
        total += got;
    }
    return total;
}

uint64_t BlockTreeRecordsReader::File::Size() const
{
    LARGE_INTEGER size;
    if (!::GetFileSizeEx(m_handle, &size)) {
        throw BlockTreeStoreError{strprintf("block tree store: the size of %s cannot be read: %s", m_name, Win32ErrorString(int(::GetLastError())))};
    }
    return uint64_t(size.QuadPart);
}
#else
size_t BlockTreeRecordsReader::File::ReadAt(uint64_t offset, std::span<std::byte> into) const
{
    size_t total{0};
    while (total < into.size()) {
        const uint64_t at{offset + total};
        if (at > uint64_t(std::numeric_limits<off_t>::max())) {
            throw BlockTreeStoreError{strprintf("block tree store: %s cannot be read at offset %u: offset out of range", m_name, at)};
        }
        const auto rest{into.subspan(total)};
        const ssize_t got{::pread(m_fd, rest.data(), rest.size(), static_cast<off_t>(at))};
        if (got < 0) {
            if (errno == EINTR) continue;
            throw BlockTreeStoreError{strprintf("block tree store: %s cannot be read at offset %u: %s", m_name, at, SysErrorString(errno))};
        }
        if (got == 0) break;
        total += size_t(got);
    }
    return total;
}

uint64_t BlockTreeRecordsReader::File::Size() const
{
    struct stat info;
    if (::fstat(m_fd, &info) != 0) {
        throw BlockTreeStoreError{strprintf("block tree store: the size of %s cannot be read: %s", m_name, SysErrorString(errno))};
    }
    return uint64_t(info.st_size);
}
#endif

BlockTreeRecordsReader::BlockTreeRecordsReader(std::unique_ptr<File> file, uint64_t number)
    : m_file{std::move(file)}
{
    std::array<std::byte, BLOCK_TREE_HEADER_SIZE> bytes;
    if (m_file->ReadAt(0, bytes) < BLOCK_TREE_HEADER_SIZE) {
        throw CorruptError(number, "header too short");
    }
    const auto header{DecodeBlockTreeRecordsHeader(bytes)};
    if (!header) {
        if (header.error().kind == BlockTreeHeaderError::Kind::UNSUPPORTED_VERSION) {
            throw BlockTreeStoreError{strprintf("block tree store: %s %s", RecordsName(number), header.error().reason)};
        }
        throw CorruptError(number, header.error().reason);
    }
    if (header->file_number != number) {
        throw BlockTreeStoreError{strprintf("block tree store: %s names records file %u", RecordsName(number), header->file_number)};
    }
    m_header = *header;
}

BlockTreeRecordsReader::~BlockTreeRecordsReader() = default;

std::unique_ptr<BlockTreeRecordsReader> BlockTreeRecordsReader::Open(const fs::path& dir, uint64_t number)
{
    const std::string name{RecordsName(number)};
    const fs::path path{dir / fs::u8path(name)};
#ifdef WIN32
    // Shared to read and write, as a writer may hold the file open, but not to delete: the file
    // cannot be renamed or removed while it is open here.
    const HANDLE handle{::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    if (handle == INVALID_HANDLE_VALUE) {
        const DWORD err{::GetLastError()};
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return nullptr;
        const std::string error{strprintf("block tree store: %s cannot be opened: %s", name, Win32ErrorString(int(err)))};
        // Opening a file whose removal is pending fails with ERROR_ACCESS_DENIED.
        if (err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED) throw BlockTreeFileInUseError{error};
        throw BlockTreeStoreError{error};
    }
    auto file{std::make_unique<File>(handle, name)};
#else
    int fd{-1};
    do {
        fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        if (errno == ENOENT) return nullptr;
        throw BlockTreeStoreError{strprintf("block tree store: %s cannot be opened: %s", name, SysErrorString(errno))};
    }
    auto file{std::make_unique<File>(fd, name)};
#endif
    return std::unique_ptr<BlockTreeRecordsReader>{new BlockTreeRecordsReader{std::move(file), number}};
}

uint64_t BlockTreeRecordsReader::Size() const
{
    return m_file->Size();
}

std::optional<uint64_t> BlockTreeRecordsReader::FindLastMarker(uint64_t from, uint64_t to) const
{
    const auto& marker{m_header.file_id};
    std::vector<std::byte> bytes;
    // The last bytes on their own first: a file mostly ends with a marker.
    for (uint64_t chunk{marker.size()}; to >= from + marker.size(); chunk = READ_CHUNK) {
        const uint64_t at{to - std::min(chunk, to - from)};
        bytes.resize(size_t(to - at));
        const size_t read{m_file->ReadAt(at, bytes)};
        const auto found{std::ranges::find_end(std::span{bytes}.first(read), marker)};
        if (!found.empty()) return at + uint64_t(found.data() - bytes.data()) + marker.size();
        // The next chunk ends with the bytes a marker could share with this one.
        to = at + marker.size() - 1;
    }
    return std::nullopt;
}

std::optional<std::string> BlockTreeRecordsReader::ReadRecords(BlockTreeRecordsDecoder& decoder, uint64_t to, const std::function<bool(BlockTreeRecordsDecoder::Result)>& on_record) const
{
    // buffer[buffer_pos..] is what was read and not checked yet: the bytes of the file from
    // decoder.Offset() up to `read_offset`.
    std::vector<std::byte> buffer;
    size_t buffer_pos{0};
    uint64_t read_offset{decoder.Offset()};
    while (decoder.Offset() < to) {
        const uint64_t before{decoder.Offset()};
        // The buffer starts empty, so the first call returns MORE, which reads the first chunk.
        const auto result{decoder.Next(std::span{buffer}.subspan(buffer_pos))};
        if (result == BlockTreeRecordsDecoder::Result::FAULT) return decoder.Fault();
        if (result == BlockTreeRecordsDecoder::Result::MORE) {
            // Keep only the bytes not checked yet, and read on after them.
            buffer.erase(buffer.begin(), buffer.begin() + buffer_pos);
            buffer_pos = 0;
            const size_t have{buffer.size()};
            buffer.resize(have + size_t(std::min<uint64_t>(READ_CHUNK, to - read_offset)));
            const size_t read{read_offset < to ? m_file->ReadAt(read_offset, std::span{buffer}.subspan(have)) : 0};
            // Nothing is left before `to`, or the file ends before it: the record is cut short.
            if (read == 0) return strprintf("it reaches past offset %u", read_offset);
            buffer.resize(have + read);
            read_offset += read;
            continue;
        }
        buffer_pos += size_t(decoder.Offset() - before);
        if (!on_record(result)) break;
    }
    return std::nullopt;
}

std::optional<BlockTreeRecordsReader::Tail> BlockTreeRecordsReader::InspectTail() const
{
    const uint64_t size{Size()};
    const auto published{FindLastMarker(BLOCK_TREE_HEADER_SIZE, size)};
    if (!published) throw CorruptError(m_header.file_number, "it holds no publish marker");
    if (*published == size) return std::nullopt;

    // The commit record before the marker has the generation that the next batch must follow.
    if (*published < BLOCK_TREE_HEADER_SIZE + BLOCK_TREE_COMMIT_RECORD_SIZE + BLOCK_TREE_PUBLISH_MARKER_SIZE) {
        throw CorruptError(m_header.file_number, strprintf("no batch fits before the publish marker that ends at offset %u", *published));
    }
    const uint64_t commit_offset{*published - BLOCK_TREE_PUBLISH_MARKER_SIZE - BLOCK_TREE_COMMIT_RECORD_SIZE};
    std::array<std::byte, BLOCK_TREE_COMMIT_RECORD_SIZE> commit{};
    // These bytes lie before the marker found above. A short read would leave zeros, which fail the
    // check below.
    m_file->ReadAt(commit_offset, commit);
    const auto last{DecodeBlockTreeCommitRecord(commit, m_header, commit_offset)};
    if (!last) throw CorruptError(m_header.file_number, strprintf("the record at offset %u is invalid: %s", commit_offset, last.error()));

    BlockTreeRecordsDecoder decoder{m_header, *published, last->generation};
    // After the last marker, the first commit record is one that lacks its marker: stop there.
    const auto fault{ReadRecords(decoder, size, [](auto result) { return result != BlockTreeRecordsDecoder::Result::COMMIT; })};
    const auto& batch{decoder.CommittedBatch()};
    return Tail{
        .end = batch ? batch->end : *published,
        .needs_marker = batch.has_value(),
        .fault = fault ? strprintf("the record at offset %u is invalid: %s", decoder.Offset(), *fault) : "",
    };
}

bool BlockTreeRecordsReader::LoadBatches(const BlockTreeBlockFn& on_block, const BlockTreeFileFn& on_file)
{
    using Result = BlockTreeRecordsDecoder::Result;
    const auto end{FindLastMarker(m_loaded.end, Size())};
    if (!end) return false;
    BlockTreeRecordsDecoder decoder{m_header, m_loaded.end, m_loaded.generation};
    Result last{Result::MORE};
    const auto fault{ReadRecords(decoder, *end, [&](Result result) {
        if (result == Result::BLOCK && on_block) on_block(decoder.Block());
        if (result == Result::FILE && on_file) on_file(decoder.File());
        last = result;
        return true;
    })};
    if (fault) throw CorruptError(m_header.file_number, strprintf("the record at offset %u is invalid: %s", decoder.Offset(), *fault));
    // The bytes found as a marker may be the end of another record.
    if (last != Result::PUBLISHED) throw CorruptError(m_header.file_number, strprintf("a batch is cut short at offset %u", *end));
    // The decoder accepts a publish marker only after a commit record.
    const auto& batch{*Assert(decoder.CommittedBatch())};
    m_loaded = {.generation = batch.generation, .flags = batch.flags, .end = *end};
    return true;
}
} // namespace kernel
