// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/blocktreestore.h>

#include <kernel/blocktreefiles.h>
#include <kernel/blocktreeformat.h>
#include <random.h>
#include <streams.h>
#include <sync.h>
#include <tinyformat.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/log.h>
#include <util/syserror.h>

#include <cerrno>
#include <cstdio>
#include <ios>
#include <limits>
#include <optional>
#include <set>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

class CDiskBlockIndex;

namespace kernel {
//! Writes one records file, from an offset on. Uses standard stdio buffering: Flush() pushes buffered
//! writes into the OS page cache so readers see them, and Sync() flushes and syncs.
class BlockTreeRecordsWriter
{
    AutoFile m_file;
    const std::string m_name;

    BlockTreeRecordsWriter(std::FILE* file, std::string name) : m_file{file}, m_name{std::move(name)} {}

public:
    //! Everything the store counts on in the file was synced, so a close that fails loses nothing.
    ~BlockTreeRecordsWriter() { (void)m_file.fclose(); }

    //! The records file of this number, to write to from `offset` on.
    static std::unique_ptr<BlockTreeRecordsWriter> Open(const fs::path& dir, uint64_t number, uint64_t offset)
    {
        const std::string name{RecordsName(number)};
        AutoFile file{fsbridge::fopen(dir / fs::u8path(name), "rb+")};
        if (file.IsNull()) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be opened: %s", name, SysErrorString(errno))};
        try {
            file.seek(int64_t(offset), SEEK_SET);
        } catch (const std::ios_base::failure& e) {
            (void)file.fclose();
            throw BlockTreeStoreError{strprintf("block tree store: %s cannot be opened at offset %u: %s", name, offset, e.what())};
        }
        return std::unique_ptr<BlockTreeRecordsWriter>{new BlockTreeRecordsWriter{file.release(), name}};
    }

    //! A new records file of this number, under its temporary name.
    static std::unique_ptr<BlockTreeRecordsWriter> Create(const fs::path& dir, uint64_t number)
    {
        const std::string name{TemporaryName(number)};
        std::FILE* const file{fsbridge::fopen(dir / fs::u8path(name), "wb")};
        if (!file) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be created: %s", name, SysErrorString(errno))};
        return std::unique_ptr<BlockTreeRecordsWriter>{new BlockTreeRecordsWriter{file, name}};
    }

    void Append(std::span<const std::byte> bytes)
    {
        try {
            m_file.write(bytes);
        } catch (const std::ios_base::failure& e) {
            throw BlockTreeStoreError{strprintf("block tree store: %s cannot be written: %s", m_name, e.what())};
        }
    }

    void Flush()
    {
        if (m_file.fflush() != 0) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be flushed: %s", m_name, SysErrorString(errno))};
    }

    void Sync()
    {
        if (!m_file.Commit()) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be synced", m_name)};
    }

    void Truncate(uint64_t size)
    {
        if (!m_file.Truncate(size)) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be truncated to %u bytes", m_name, size)};
    }

    //! Close the file, throwing BlockTreeStoreError on failure.
    void Close()
    {
        if (m_file.fclose() != 0) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be closed", m_name)};
    }
};

namespace {
constexpr const char* LOCK_NAME{"writer.lock"};

//! The records file of this number, to read. Throws if it is not there.
std::unique_ptr<BlockTreeRecordsReader> OpenToRead(const fs::path& dir, uint64_t number)
{
    auto reader{BlockTreeRecordsReader::Open(dir, number)};
    if (!reader) throw BlockTreeStoreError{strprintf("block tree store: %s is not there", RecordsName(number))};
    return reader;
}

//! Repair the records file with `header`, `size` bytes long, which ends with `tail`: cut off what is
//! after the last whole batch, and write its publish marker if that is missing. `writer` is at
//! tail.end. Returns the offset after the last publish marker, which is the end of the file then.
uint64_t RepairTail(BlockTreeRecordsWriter& writer, const BlockTreeRecordsHeader& header, const BlockTreeRecordsReader::Tail& tail, uint64_t size)
{
    const std::string name{RecordsName(header.file_number)};
    if (tail.end < size) {
        LogWarning("Block tree store: cutting off %u bytes after the last batch of %s, at offset %u%s", size - tail.end, name, tail.end,
                   tail.fault.empty() ? "" : strprintf(" (%s)", tail.fault));
        writer.Truncate(tail.end);
    }
    // The cut must be durable before new bytes go here, and the batch before its marker is written.
    writer.Sync();
    if (!tail.needs_marker) return tail.end;
    LogInfo("Block tree store: the last batch of %s was not published, publishing it at offset %u", name, tail.end);
    writer.Append(header.file_id);
    writer.Flush();
    return tail.end + BLOCK_TREE_PUBLISH_MARKER_SIZE;
}

uint64_t NextFileNumber(uint64_t number)
{
    if (number == std::numeric_limits<uint64_t>::max()) {
        throw BlockTreeStoreError{strprintf("block tree store: there is no records file number above %u", number)};
    }
    return number + 1;
}

bool TryRemove(const fs::path& dir, const std::string& name)
{
    std::error_code error;
    if (fs::remove(dir / fs::u8path(name), error)) return true;
    LogWarning("Block tree store: %s cannot be removed (%s), the next rewrite or open tries again", name, error ? error.message() : "it is not there");
    return false;
}
} // namespace

namespace {
//! The directories of the stores this process has open to write. On POSIX, a file lock does not keep
//! out a second lock from the process that holds it, so this does.
GlobalMutex g_writer_dirs_mutex;
std::set<std::string> g_writer_dirs GUARDED_BY(g_writer_dirs_mutex);
} // namespace

BlockTreeStore::DirectoryLock::DirectoryLock(fs::path dir) : m_dir{std::move(dir)}
{
    std::error_code error;
    fs::create_directories(m_dir, error);
    if (error) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be created: %s", fs::PathToString(m_dir), error.message())};
    // One name for the directory however it is spelled, through links too.
    const fs::path canonical{fs::canonical(m_dir, error)};
    if (error) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be resolved: %s", fs::PathToString(m_dir), error.message())};
    m_key = fs::PathToString(canonical);

    LOCK(g_writer_dirs_mutex);
    // Before the lock file is touched: on POSIX, closing it anywhere in this process would release
    // the lock that an open store holds.
    if (!g_writer_dirs.insert(m_key).second) {
        throw BlockTreeStoreError{strprintf("block tree store: %s is open to write in this process already", fs::PathToString(m_dir))};
    }
    const fs::path file{m_dir / fs::u8path(LOCK_NAME)};
    if (auto created{fsbridge::fopen(file, "a")}) {
        std::fclose(created);
    } else {
        g_writer_dirs.erase(m_key);
        throw BlockTreeStoreError{strprintf("block tree store: the lock file in %s cannot be created", fs::PathToString(m_dir))};
    }
    m_file_lock = std::make_unique<fsbridge::FileLock>(file);
    if (!m_file_lock->TryLock()) {
        g_writer_dirs.erase(m_key);
        throw BlockTreeStoreError{strprintf("block tree store: %s is held by another process: %s", fs::PathToString(m_dir), m_file_lock->GetReason())};
    }
}

BlockTreeStore::DirectoryLock::~DirectoryLock()
{
    // Before the directory is free for another store of this process: on POSIX, this close would
    // release that store's lock too.
    m_file_lock.reset();
    LOCK(g_writer_dirs_mutex);
    g_writer_dirs.erase(m_key);
}

BlockTreeStore::Batch::Batch(BlockTreeStore& store, const BlockTreeRecordsHeader& header, uint64_t offset, std::unique_ptr<BlockTreeRecordsWriter> new_file)
    : m_store{&store}, m_header{header}, m_encoder{header, offset}, m_new_file{std::move(new_file)}
{
    m_store->m_batch_open = true;
}

BlockTreeStore::Batch::Batch(Batch&& other) noexcept
    : m_store{std::exchange(other.m_store, nullptr)}, m_header{other.m_header}, m_encoder{other.m_encoder},
      m_scratch{std::move(other.m_scratch)}, m_new_file{std::move(other.m_new_file)}
{
}

BlockTreeStore::Batch::~Batch()
{
    if (!m_store) return;
    m_store->m_batch_open = false;
    // An uncommitted new file: remove its temporary file now, or let the next open do it.
    if (m_new_file) {
        m_new_file.reset();
        (void)TryRemove(m_store->m_dir, TemporaryName(m_header.file_number));
    }
}

void BlockTreeStore::Batch::WriteScratch()
{
    Assert(m_store);
    if (m_scratch.empty()) return;
    // From here on, the store's file (or its stdio buffer) holds part of this batch.
    if (!m_new_file) m_store->m_failed = true;
    (m_new_file ? *m_new_file : *m_store->m_writer).Append(m_scratch);
    m_scratch.clear();
}

void BlockTreeStore::Batch::Add(const CDiskBlockIndex& block)
{
    Assert(m_store);
    m_encoder.Add(m_scratch, block);
    WriteScratch();
}

void BlockTreeStore::Batch::Add(const DiskBlockFileInfo& file)
{
    Assert(m_store);
    m_encoder.Add(m_scratch, file);
    WriteScratch();
}

bool BlockTreeStore::Exists(const fs::path& dir)
{
    std::error_code error;
    if (!fs::is_directory(dir, error)) return false;
    return !ListRecordsFiles(dir).empty();
}

void BlockTreeStore::RemoveTemporaryFiles() const
{
    for (const uint64_t number : ListTemporaryFiles(m_dir)) {
        if (!TryRemove(m_dir, TemporaryName(number))) {
            throw BlockTreeStoreError{strprintf("block tree store: %s cannot be removed", TemporaryName(number))};
        }
    }
}

void BlockTreeStore::Create(fs::path dir, const std::function<BlockTreeFlags(Batch&)>& populate)
{
    BlockTreeStore{CreateTag{}, std::move(dir), populate};
}

BlockTreeStore::BlockTreeStore(CreateTag, fs::path dir, const std::function<BlockTreeFlags(Batch&)>& populate)
    : m_dir{std::move(dir)}, m_lock{m_dir}
{
    RemoveTemporaryFiles();
    if (!ListRecordsFiles(m_dir).empty()) {
        throw BlockTreeStoreError{strprintf("block tree store: %s already holds a store", fs::PathToString(m_dir))};
    }
    auto batch{BeginNewFile(0)};
    const BlockTreeFlags flags{populate ? populate(batch) : BlockTreeFlags{}};
    Commit(std::move(batch), flags);
}

BlockTreeStore::BlockTreeStore(fs::path dir, const Options& options)
    : m_dir{std::move(dir)}, m_lock{m_dir}
{
    RemoveTemporaryFiles();

    const auto numbers{ListRecordsFiles(m_dir)};
    if (numbers.size() > 2) {
        throw BlockTreeStoreError{strprintf("block tree store: %s holds %u records files, more than a store leaves", fs::PathToString(m_dir), numbers.size())};
    }

    if (options.wipe) {
        // The new store goes above the files there are, so a reader of the highest moves to it.
        // If there are two, the older goes first: there are never more than two.
        if (numbers.size() == 2) RemoveNow(numbers.back());
        CreateEmpty(numbers.empty() ? 0 : NextFileNumber(numbers.front()), BlockTreeFlags{.reindexing = true});
        return;
    }
    if (numbers.empty()) {
        CreateEmpty(0, BlockTreeFlags{});
        return;
    }

    // The highest records file is the store; the first Load() reads it. It got its name after its
    // first batch was synced, so a bad header is corruption, never what a power cut left.
    m_header = OpenToRead(m_dir, numbers.front())->Header();
}

BlockTreeStore::~BlockTreeStore() = default;

void BlockTreeStore::CreateEmpty(uint64_t number, const BlockTreeFlags& flags)
{
    m_loaded = true;
    Commit(BeginNewFile(number), flags);
}

void BlockTreeStore::RemoveNow(uint64_t number) const
{
    if (!TryRemove(m_dir, RecordsName(number))) {
        throw BlockTreeStoreError{strprintf("block tree store: %s cannot be removed (a reader may still have it open); try again later", RecordsName(number))};
    }
}

const BlockTreeFlags& BlockTreeStore::Flags() const
{
    if (!m_loaded) throw BlockTreeStoreError{"block tree store: flags read before it was loaded"};
    return m_flags;
}

void BlockTreeStore::Load(const BlockTreeBlockFn& block, const BlockTreeFileFn& file)
{
    // Loaded before, or made by the open, which leaves nothing to read.
    if (m_loaded) return;
    const uint64_t number{m_header.file_number};
    const auto reader{OpenToRead(m_dir, number)};
    const uint64_t size{reader->Size()};
    const auto tail{reader->InspectTail()};
    auto writer{BlockTreeRecordsWriter::Open(m_dir, number, tail ? tail->end : size)};
    const uint64_t end{tail ? RepairTail(*writer, m_header, *tail, size) : size};

    // The file ends with its last publish marker now, so this reads all of it, and any fault is
    // corruption.
    reader->LoadBatches(block, file);
    const auto& loaded{reader->Loaded()};
    // The repair and the load must agree on where the file ends: the next batch goes there.
    if (loaded.end != end) throw CorruptError(number, strprintf("its last publish marker ends at offset %u, not at %u", loaded.end, end));
    m_generation = loaded.generation;
    m_flags = loaded.flags;
    m_end = end;
    m_writer = std::move(writer);
    // A writer that died right after the rename may not have synced the name of the file.
    DirectoryCommit(m_dir);
    m_loaded = true;
    (void)RemoveOthers();
}

bool BlockTreeStore::RemoveOthers()
{
    const auto numbers{ListRecordsFiles(m_dir)};
    if (numbers.size() <= 1) return true;
    // What readers trust of the store's file is synced before the file they may be reading goes.
    m_writer->Sync();
    bool removed{false};
    bool left{false};
    for (const uint64_t number : numbers) {
        if (number == m_header.file_number) continue;
        if (TryRemove(m_dir, RecordsName(number))) {
            removed = true;
        } else {
            left = true;
        }
    }
    if (removed) DirectoryCommit(m_dir);
    return !left;
}

void BlockTreeStore::CheckWritable() const
{
    if (!m_loaded) throw BlockTreeStoreError{"block tree store: written to before it was loaded"};
    if (m_failed) throw BlockTreeStoreError{"block tree store: a write failed before, the store takes no further write"};
    if (m_batch_open) throw BlockTreeStoreError{"block tree store: a batch is being written already"};
}

BlockTreeStore::Batch BlockTreeStore::Begin()
{
    CheckWritable();
    return Batch{*this, m_header, m_end, nullptr};
}

BlockTreeStore::Batch BlockTreeStore::BeginNewFile(uint64_t number)
{
    auto file{BlockTreeRecordsWriter::Create(m_dir, number)};
    const BlockTreeRecordsHeader header{.file_id = FastRandomContext{}.randbytes<BLOCK_TREE_PUBLISH_MARKER_SIZE>(), .file_number = number};
    file->Append(EncodeBlockTreeRecordsHeader(header));
    return Batch{*this, header, BLOCK_TREE_HEADER_SIZE, std::move(file)};
}

std::optional<BlockTreeStore::Batch> BlockTreeStore::BeginRewrite()
{
    CheckWritable();
    if (!RemoveOthers()) return std::nullopt;
    return BeginNewFile(NextFileNumber(m_header.file_number));
}

void BlockTreeStore::Write(Batch batch)
{
    Commit(std::move(batch), m_flags);
}

void BlockTreeStore::Commit(Batch batch, const BlockTreeFlags& flags)
{
    // No CheckWritable(): Begin() and BeginRewrite() did it, and this batch may have set m_failed.
    Assert(batch.m_store == this);
    const uint64_t generation{batch.m_new_file ? 1 : m_generation + 1};
    const auto info{batch.m_encoder.Commit(batch.m_scratch, generation, flags)};
    batch.WriteScratch();
    if (batch.m_new_file) {
        CommitNewFile(batch, info);
        return;
    }
    m_writer->Sync();
    // The publish marker is not synced: the sync of the next batch covers it.
    m_writer->Append(m_header.file_id);
    m_writer->Flush();
    m_end = info.end + BLOCK_TREE_PUBLISH_MARKER_SIZE;
    m_generation = info.generation;
    m_flags = flags;
    m_failed = false;
}

void BlockTreeStore::CommitNewFile(Batch& batch, const BlockTreeBatchInfo& info)
{
    const uint64_t number{batch.m_header.file_number};
    BlockTreeRecordsWriter& file{*batch.m_new_file};
    file.Sync();
    // The publish marker is synced too, before the file gets its name: a records file is never
    // there without a published batch.
    file.Append(batch.m_header.file_id);
    file.Sync();
    // Windows refuses to rename an open file.
    file.Close();
    // The batch no longer owns the file: if a step below fails, the next open removes or takes it.
    batch.m_new_file.reset();

    // Stays set if a step below fails: only the next open can tell which file is the store.
    m_failed = true;
    // The old file of a rewrite gets no later batch whose sync would cover its last publish marker.
    // Synced here, the marker is there after a power cut that undoes the rename.
    if (m_writer) m_writer->Sync();
    std::error_code error;
    fs::rename(m_dir / fs::u8path(TemporaryName(number)), m_dir / fs::u8path(RecordsName(number)), error);
    if (error) throw BlockTreeStoreError{strprintf("block tree store: %s cannot be renamed: %s", TemporaryName(number), error.message())};
    DirectoryCommit(m_dir);

    m_end = info.end + BLOCK_TREE_PUBLISH_MARKER_SIZE;
    // This also closes the old file of a rewrite: Windows cannot remove it while it is open.
    m_writer = BlockTreeRecordsWriter::Open(m_dir, number, m_end);
    m_header = batch.m_header;
    m_generation = info.generation;
    m_flags = info.flags;
    // The new file is the store now, whatever becomes of the old one.
    m_failed = false;
    (void)RemoveOthers();
}

void BlockTreeStore::WriteReindexing(bool reindexing)
{
    if (Flags().reindexing == reindexing) return;
    BlockTreeFlags flags{m_flags};
    flags.reindexing = reindexing;
    Commit(Begin(), flags);
}

void BlockTreeStore::WritePruned(bool pruned)
{
    if (Flags().pruned == pruned) return;
    BlockTreeFlags flags{m_flags};
    flags.pruned = pruned;
    Commit(Begin(), flags);
}
} // namespace kernel
