// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crc32c/include/crc32c/crc32c.h>
#include <crypto/common.h>
#include <kernel/blocktreefiles.h>
#include <kernel/blocktreereader.h>
#include <kernel/blocktreestore.h>
#include <span.h>
#include <test/util/common.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <util/byte_units.h>
#include <util/fs.h>
#include <util/string.h>
#include <util/time.h>

#include <boost/test/unit_test.hpp>

#ifdef WIN32
#include <windows.h>
#endif

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <map>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using kernel::BlockTreeReader;
using kernel::BlockTreeRecordsReader;
using kernel::BlockTreeRefresh;
using kernel::BlockTreeStore;
using kernel::BlockTreeStoreError;
using kernel::CBlockFileInfo;
using kernel::DiskBlockFileInfo;

namespace {
//! About 1.9 MB of blocks: more than the write buffer, and than the 1 MiB read at a time.
constexpr int LARGE_BATCH{20'000};

//! A block record. Tests use `status` to tell two records of one height apart.
CDiskBlockIndex Block(int height, uint32_t status = 1)
{
    CDiskBlockIndex block;
    block.nHeight = height;
    block.nStatus = status;
    block.nTx = unsigned(height) + 1;
    // The position is stored only with this bit.
    if (status & BLOCK_HAVE_DATA) block.nDataPos = uint64_t(height) * 1000;
    block.nNonce = uint32_t(height);
    block.nTime = 1'600'000'000 + uint32_t(height);
    return block;
}

CBlockFileInfo File(uint32_t blocks)
{
    CBlockFileInfo info;
    info.nBlocks = blocks;
    info.nSize = uint64_t(blocks) * 1000;
    return info;
}

//! Write the blocks of heights `from` up to `to` as one batch.
void Write(BlockTreeStore& store, int from, int to, uint32_t status = 1)
{
    auto batch{store.Begin()};
    for (int height{from}; height < to; ++height) batch.Add(Block(height, status));
    store.Write(std::move(batch));
}

//! Rewrite the store as the blocks of heights `from` up to `to`. False while it waits.
bool Rewrite(BlockTreeStore& store, int from, int to, uint32_t status = 1)
{
    auto batch{store.BeginRewrite()};
    if (!batch) return false;
    for (int height{from}; height < to; ++height) batch->Add(Block(height, status));
    store.Write(std::move(*batch));
    return true;
}

//! What a load or a refresh hands over, a later record in place of an earlier one.
struct Records {
    std::map<int, CDiskBlockIndex> blocks;
    std::map<int, CBlockFileInfo> files;

    kernel::BlockTreeBlockFn BlockFn()
    {
        return [this](const CDiskBlockIndex& block) { blocks[block.nHeight] = block; };
    }
    kernel::BlockTreeFileFn FileFn()
    {
        return [this](const DiskBlockFileInfo& file) { files[file.block_file_number] = file.info; };
    }
};

struct Dir {
    fs::path path;

    fs::path Records(uint64_t number) const { return path / fs::u8path("records." + util::ToString(number)); }
    fs::path Temporary(uint64_t number) const { return path / fs::u8path("records." + util::ToString(number) + ".tmp"); }
    bool Has(uint64_t number) const { return fs::exists(Records(number)); }
    uint64_t Size(uint64_t number) const { return fs::file_size(Records(number)); }
    void Resize(uint64_t number, uint64_t size) const { fs::resize_file(Records(number), size); }
    //! Cut off the publish marker at the end of the file.
    void CutMarker(uint64_t number) const { Resize(number, Size(number) - kernel::BLOCK_TREE_PUBLISH_MARKER_SIZE); }

    std::vector<char> Bytes(uint64_t number) const
    {
        std::ifstream file{Records(number).std_path(), std::ios::binary};
        return {std::istreambuf_iterator<char>{file}, {}};
    }
    void Put(uint64_t number, const std::vector<char>& bytes) const
    {
        std::ofstream file{Records(number).std_path(), std::ios::binary | std::ios::trunc};
        file.write(bytes.data(), bytes.size());
    }
    //! Flip a byte, as a write a power cut lost would leave other bytes than were written.
    void Flip(uint64_t number, uint64_t offset) const
    {
        auto bytes{Bytes(number)};
        bytes.at(offset) = char(~bytes.at(offset));
        Put(number, bytes);
    }
};

//! A store as the node opens it: opened, and loaded.
struct Store : BlockTreeStore {
    //! What the load handed over.
    Records loaded;

    Store(const Dir& dir, bool wipe)
        : BlockTreeStore{dir.path, {.wipe = wipe}}
    {
        Load(loaded.BlockFn(), loaded.FileFn());
    }
};

Store Open(const Dir& dir, bool wipe = false)
{
    return Store{dir, wipe};
}

//! What the highest records file holds up to its last publish marker.
struct OnDisk {
    Records records;
    uint64_t file_number{0};
    std::array<std::byte, kernel::BLOCK_TREE_PUBLISH_MARKER_SIZE> file_id{};
    uint64_t generation{0};
    //! The offset after the last publish marker.
    uint64_t length{0};

    explicit OnDisk(const Dir& dir)
    {
        file_number = kernel::ListRecordsFiles(dir.path).at(0);
        const auto reader{BlockTreeRecordsReader::Open(dir.path, file_number)};
        BOOST_REQUIRE(reader);
        file_id = reader->Header().file_id;
        BOOST_REQUIRE(reader->LoadBatches(records.BlockFn(), records.FileFn()));
        generation = reader->Loaded().generation;
        length = reader->Loaded().end;
    }
};

//! A reader that only looks at the view, and takes none of its records.
BlockTreeReader OpenReader(const Dir& dir)
{
    return BlockTreeReader{dir.path, {}, {}};
}

//! What a fresh reader sees in `dir`.
Records ReadAll(const Dir& dir)
{
    Records records;
    (void)BlockTreeReader{dir.path, records.BlockFn(), records.FileFn()};
    return records;
}

//! Refresh `reader` into `records`, which hold what it handed over before.
BlockTreeRefresh Refresh(BlockTreeReader& reader, Records& records)
{
    return reader.Refresh([&] { records = {}; }, records.BlockFn(), records.FileFn());
}

//! Neither a writer nor a reader opens the store, for the reason given.
void CheckOpenThrows(const Dir& dir, const std::string& reason)
{
    BOOST_CHECK_EXCEPTION(Open(dir), BlockTreeStoreError, HasReason{reason});
    BOOST_CHECK_EXCEPTION(OpenReader(dir), BlockTreeStoreError, HasReason{reason});
}

struct BlockTreeStoreTest : BasicTestingSetup {
    const Dir dir{m_path_root / "blocktree"};
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(blocktreestore_tests, BlockTreeStoreTest)

BOOST_AUTO_TEST_CASE(create_write_reopen)
{
    decltype(OnDisk::file_id) file_id{};
    {
        auto store{Open(dir)};
        // A new store: records.0, with one batch and no records.
        const OnDisk created{dir};
        BOOST_CHECK_EQUAL(created.file_number, 0U);
        BOOST_CHECK_EQUAL(created.generation, 1U);
        BOOST_CHECK(created.records.blocks.empty());
        BOOST_CHECK(!BlockTreeRecordsReader::Open(dir.path, 1));
        file_id = created.file_id;
        Write(store, 0, 3);
        auto batch{store.Begin()};
        batch.Add(Block(1, 7));
        batch.Add(DiskBlockFileInfo{.block_file_number = 0, .info = File(3)});
        store.Write(std::move(batch));
        store.WriteReindexing(true);
        store.WritePruned(true);
        // Set as asked: nothing is written.
        store.WritePruned(true);
        BOOST_CHECK_EQUAL(OnDisk{dir}.generation, 5U);
    }
    auto store{Open(dir)};
    // The same store, with nothing behind its last batch.
    const OnDisk reopened{dir};
    BOOST_CHECK_EQUAL(reopened.generation, 5U);
    BOOST_CHECK(reopened.file_id == file_id);
    BOOST_CHECK_EQUAL(reopened.length, dir.Size(0));
    BOOST_CHECK(store.Flags().reindexing);
    BOOST_CHECK(store.Flags().pruned);
    const auto& records{store.loaded};
    BOOST_CHECK_EQUAL(records.blocks.size(), 3U);
    BOOST_CHECK(records.blocks.at(1) == Block(1, 7));
    BOOST_CHECK(records.files.at(0) == File(3));
}

BOOST_AUTO_TEST_CASE(create_populated)
{
    // A populate that throws leaves no store, and no temporary file.
    BOOST_CHECK_THROW(
        BlockTreeStore::Create(dir.path, [](BlockTreeStore::Batch& batch) -> kernel::BlockTreeFlags {
            batch.Add(Block(0));
            throw std::runtime_error{"abort"};
        }),
        std::runtime_error);
    BOOST_CHECK(!BlockTreeStore::Exists(dir.path));
    BOOST_CHECK(!fs::exists(dir.Temporary(0)));

    // The records and the flags of the populate are the first batch of records.0.
    BlockTreeStore::Create(dir.path, [](BlockTreeStore::Batch& batch) {
        for (int height{0}; height < 4; ++height) batch.Add(Block(height, 5));
        batch.Add(DiskBlockFileInfo{.block_file_number = 2, .info = File(7)});
        return kernel::BlockTreeFlags{.reindexing = true, .pruned = true};
    });
    BOOST_CHECK(BlockTreeStore::Exists(dir.path));
    BOOST_CHECK_EQUAL(OnDisk{dir}.file_number, 0U);
    BOOST_CHECK_EQUAL(OnDisk{dir}.generation, 1U);

    // Where there is a store already, Create() throws and leaves it as it is.
    BOOST_CHECK_EXCEPTION(
        BlockTreeStore::Create(dir.path, {}),
        BlockTreeStoreError, HasReason{"already holds a store"});

    // Opened, the store has no flags and takes no write before Load(), which hands its records over.
    {
        BlockTreeStore unloaded{dir.path, {}};
        BOOST_CHECK_EXCEPTION(unloaded.Flags(), BlockTreeStoreError, HasReason{"flags read before it was loaded"});
        BOOST_CHECK_EXCEPTION(unloaded.Begin(), BlockTreeStoreError, HasReason{"written to before it was loaded"});
        // Not even to clear a flag, which the file has set.
        BOOST_CHECK_EXCEPTION(unloaded.WriteReindexing(false), BlockTreeStoreError, HasReason{"flags read before it was loaded"});
        BOOST_CHECK_EXCEPTION(unloaded.WritePruned(false), BlockTreeStoreError, HasReason{"flags read before it was loaded"});
        // Nor after a load that a callback stopped.
        BOOST_CHECK_THROW(unloaded.Load([](const CDiskBlockIndex&) { throw std::runtime_error{"stop"}; }, {}), std::runtime_error);
        BOOST_CHECK_EXCEPTION(unloaded.Begin(), BlockTreeStoreError, HasReason{"written to before it was loaded"});
    }
    auto store{Open(dir)};
    BOOST_CHECK_EQUAL(store.loaded.blocks.size(), 4U);
    BOOST_CHECK_EQUAL(store.loaded.blocks.at(3).nStatus, 5U);
    BOOST_CHECK_EQUAL(store.loaded.files.at(2).nBlocks, 7U);
    BOOST_CHECK(store.Flags().reindexing);
    BOOST_CHECK(store.Flags().pruned);
}

BOOST_AUTO_TEST_CASE(rewrite)
{
    {
        auto store{Open(dir)};
        const auto file_id{OnDisk{dir}.file_id};
        Write(store, 0, 4);
        BOOST_CHECK(Rewrite(store, 0, 4, 9));
        BOOST_CHECK_EQUAL(OnDisk{dir}.file_number, 1U);
        BOOST_CHECK_EQUAL(OnDisk{dir}.generation, 1U);
        BOOST_CHECK(OnDisk{dir}.file_id != file_id);
        BOOST_CHECK(!dir.Has(0));
        Write(store, 4, 5);
    }
    auto store{Open(dir)};
    BOOST_CHECK_EQUAL(OnDisk{dir}.file_number, 1U);
    BOOST_CHECK_EQUAL(OnDisk{dir}.generation, 2U);
    const auto& records{store.loaded};
    BOOST_CHECK_EQUAL(records.blocks.size(), 5U);
    BOOST_CHECK_EQUAL(records.blocks.at(0).nStatus, 9U);
}

BOOST_AUTO_TEST_CASE(wipe)
{
    {
        auto store{Open(dir)};
        Write(store, 0, 3);
        BOOST_CHECK(Rewrite(store, 0, 3));
    }
    const auto old_id{OnDisk{dir}.file_id};
    {
        // A new, empty store above the old one, with the reindexing flag set.
        auto store{Open(dir, /*wipe=*/true)};
        BOOST_CHECK_EQUAL(OnDisk{dir}.file_number, 2U);
        BOOST_CHECK_EQUAL(OnDisk{dir}.generation, 1U);
        BOOST_CHECK(store.Flags().reindexing);
        BOOST_CHECK(store.loaded.blocks.empty());
        BOOST_CHECK(!dir.Has(1));
    }
    auto store{Open(dir)};
    BOOST_CHECK(OnDisk{dir}.file_id != old_id);
    BOOST_CHECK(store.Flags().reindexing);
}

BOOST_AUTO_TEST_CASE(batch_goes_out_in_pieces)
{
    {
        auto store{Open(dir)};
        const uint64_t before{dir.Size(0)};
        auto batch{store.Begin()};
        for (int height{0}; height < LARGE_BATCH; ++height) batch.Add(Block(height));
        BOOST_CHECK_GT(dir.Size(0), before);
        // Readers see none of it yet.
        BOOST_CHECK(ReadAll(dir).blocks.empty());
        store.Write(std::move(batch));
        BOOST_CHECK_EQUAL(ReadAll(dir).blocks.size(), size_t(LARGE_BATCH));
    }
    BOOST_CHECK_EQUAL(Open(dir).loaded.blocks.size(), size_t(LARGE_BATCH));
}

BOOST_AUTO_TEST_CASE(batch_that_is_not_written)
{
    // Dropped after its records went to the file, a batch leaves the store failed; the next open
    // cuts off what it left.
    {
        auto store{Open(dir)};
        {
            auto batch{store.Begin()};
            for (int height{0}; height < LARGE_BATCH; ++height) batch.Add(Block(height));
        }
        BOOST_CHECK_EXCEPTION(store.Begin(), BlockTreeStoreError, HasReason{"a write failed before"});
    }
    {
        auto store{Open(dir)};
        BOOST_CHECK(store.loaded.blocks.empty());
        BOOST_CHECK_EQUAL(dir.Size(0), OnDisk{dir}.length);
        Write(store, 0, 1);
    }
    BOOST_CHECK_EQUAL(Open(dir).loaded.blocks.size(), 1U);
}

BOOST_AUTO_TEST_CASE(torn_tail_is_cut_off)
{
    uint64_t published{0};
    {
        auto store{Open(dir)};
        Write(store, 0, 2);
        published = OnDisk{dir}.length;
        Write(store, 2, 10);
    }
    // A part of a record is cut off too.
    const auto bytes{dir.Bytes(0)};
    dir.Resize(0, published + 10);
    BOOST_CHECK_EQUAL(Open(dir).loaded.blocks.size(), 2U);
    BOOST_CHECK_EQUAL(dir.Size(0), published);

    // A power cut before the sync: no marker, a damaged first record, but a whole commit record.
    dir.Put(0, bytes);
    dir.CutMarker(0);
    dir.Flip(0, published + 5);
    // A reader takes the torn batch for one not written yet.
    Records seen;
    BlockTreeReader reader{dir.path, seen.BlockFn(), seen.FileFn()};
    BOOST_CHECK_EQUAL(seen.blocks.size(), 2U);
    BOOST_CHECK(Refresh(reader, seen) == BlockTreeRefresh::Unchanged);
    {
        ASSERT_DEBUG_LOG("after the last batch of records.0");
        auto store{Open(dir)};
        BOOST_CHECK_EQUAL(dir.Size(0), published);
        BOOST_CHECK_EQUAL(store.loaded.blocks.size(), 2U);
        // The next batch goes where the torn one began.
        Write(store, 20, 21);
    }
    const auto store{Open(dir)};
    BOOST_CHECK_EQUAL(store.loaded.blocks.size(), 3U);
    BOOST_CHECK(store.loaded.blocks.contains(20));
    BOOST_CHECK(Refresh(reader, seen) == BlockTreeRefresh::Appended);
    BOOST_CHECK_EQUAL(seen.blocks.size(), 3U);
    BOOST_CHECK(seen.blocks.contains(20));
}

BOOST_AUTO_TEST_CASE(lost_publish_marker)
{
    {
        auto store{Open(dir)};
        Write(store, 0, 2);
    }
    const auto clean{dir.Bytes(0)};
    // The marker is not synced: a power cut can lose it after Write() returned. It is missing, cut
    // short or damaged, and the batch before it, which was synced, gets it again.
    for (int lost{0}; lost < 3; ++lost) {
        if (lost == 0) dir.CutMarker(0);
        if (lost == 1) dir.Resize(0, clean.size() - 2);
        if (lost == 2) dir.Flip(0, clean.size() - 3);
        BOOST_CHECK(ReadAll(dir).blocks.empty());
        BOOST_CHECK_EQUAL(Open(dir).loaded.blocks.size(), 2U);
        BOOST_CHECK(dir.Bytes(0) == clean);
        BOOST_CHECK_EQUAL(ReadAll(dir).blocks.size(), 2U);
    }
}

BOOST_AUTO_TEST_CASE(whole_batch_behind_a_torn_publish_marker)
{
    uint64_t published{0};
    {
        auto store{Open(dir)};
        Write(store, 0, 2);
        published = OnDisk{dir}.length;
        Write(store, 2, 6);
    }
    // A power cut before the sync of the last batch tore the publish marker of the batch before it,
    // and left the last batch whole but for its publish marker.
    dir.CutMarker(0);
    dir.Flip(0, published - 3);
    // A reader that has the file open while the store cuts it off.
    Records seen;
    BlockTreeReader reader{dir.path, seen.BlockFn(), seen.FileFn()};
    BOOST_CHECK(seen.blocks.empty());
    {
        // The last batch is dropped.
        auto store{Open(dir)};
        BOOST_CHECK_EQUAL(store.loaded.blocks.size(), 2U);
        BOOST_CHECK_EQUAL(dir.Size(0), published);
        BOOST_CHECK(Refresh(reader, seen) == BlockTreeRefresh::Appended);
        BOOST_CHECK_EQUAL(seen.blocks.size(), 2U);
        Write(store, 50, 51);
    }
    const auto store{Open(dir)};
    BOOST_CHECK_EQUAL(store.loaded.blocks.size(), 3U);
    BOOST_CHECK(store.loaded.blocks.contains(50));
    BOOST_CHECK(Refresh(reader, seen) == BlockTreeRefresh::Appended);
    BOOST_CHECK_EQUAL(seen.blocks.size(), 3U);
    BOOST_CHECK(seen.blocks.contains(50));
}

BOOST_AUTO_TEST_CASE(last_marker_across_two_reads)
{
    // A new store has one marker. Missing it would make the store corrupt.
    (void)Open(dir);
    const auto clean{dir.Bytes(0)};
    // The marker lies across two reads: the last 8 bytes are read first, then 1 MiB at a time.
    for (const uint64_t junk : {uint64_t{1}, uint64_t{7}, uint64_t{1_MiB - 6}, uint64_t{1_MiB}}) {
        dir.Resize(0, clean.size() + junk);
        BOOST_CHECK_NO_THROW(Open(dir));
        BOOST_CHECK(dir.Bytes(0) == clean);
    }
}

BOOST_AUTO_TEST_CASE(rewrite_cut_short)
{
    std::vector<char> old;
    {
        auto store{Open(dir)};
        Write(store, 0, 4);
        old = dir.Bytes(0);
        BOOST_CHECK(Rewrite(store, 0, 4, 9));
    }
    // A power cut before the rename: the new file still has its temporary name.
    fs::rename(dir.Records(1), dir.Temporary(1));
    dir.Put(0, old);
    BOOST_CHECK_EQUAL(ReadAll(dir).blocks.at(0).nStatus, 1U);
    {
        auto store{Open(dir)};
        BOOST_CHECK_EQUAL(store.loaded.blocks.at(0).nStatus, 1U);
        BOOST_CHECK(!fs::exists(dir.Temporary(1)));
        // A rewrite that is not written leaves nothing, and the store goes on with its old file.
        {
            auto batch{store.BeginRewrite()};
            BOOST_REQUIRE(batch);
            batch->Add(Block(0));
            BOOST_CHECK(fs::exists(dir.Temporary(1)));
        }
        BOOST_CHECK(!fs::exists(dir.Temporary(1)));
        Write(store, 4, 5);
    }
    BOOST_CHECK_EQUAL(Open(dir).loaded.blocks.size(), 5U);

    // No store at all, only a creation that did not finish: the new store starts at records.0.
    fs::rename(dir.Records(0), dir.Temporary(7));
    BOOST_CHECK(Open(dir).loaded.blocks.empty());
    BOOST_CHECK(dir.Has(0));
    BOOST_CHECK(!fs::exists(dir.Temporary(7)));
}

BOOST_AUTO_TEST_CASE(fault_in_a_published_batch_is_corruption)
{
    uint64_t published{0};
    {
        auto store{Open(dir)};
        Write(store, 0, 2);
        published = OnDisk{dir}.length;
        Write(store, 2, 4);
    }
    // Every batch was synced and published, and a byte changed since, in the records of a batch, in
    // its commit record, or in a marker before the last: the store does not go back to the batch
    // before, and nothing is cut off.
    const auto clean{dir.Bytes(0)};
    for (uint64_t offset{kernel::BLOCK_TREE_HEADER_SIZE}; offset < clean.size() - kernel::BLOCK_TREE_PUBLISH_MARKER_SIZE; ++offset) {
        auto damaged{clean};
        damaged[offset] = char(~damaged[offset]);
        dir.Put(0, damaged);
        CheckOpenThrows(dir, "records.0 is corrupt: the record at offset");
        BOOST_CHECK(dir.Bytes(0) == damaged);
    }

    // The repair needs the commit record before an unpublished batch: damaged, nothing is cut off.
    dir.Put(0, clean);
    dir.CutMarker(0);
    dir.Flip(0, published - kernel::BLOCK_TREE_PUBLISH_MARKER_SIZE - 1);
    const auto damaged{dir.Bytes(0)};
    BOOST_CHECK_EXCEPTION(Open(dir), BlockTreeStoreError, HasReason{"records.0 is corrupt: the record at offset"});
    BOOST_CHECK(dir.Bytes(0) == damaged);
}

BOOST_AUTO_TEST_CASE(records_file_without_a_published_batch_is_corruption)
{
    std::vector<char> old;
    {
        auto store{Open(dir)};
        Write(store, 0, 4);
        old = dir.Bytes(0);
        BOOST_CHECK(Rewrite(store, 0, 4, 9));
    }
    const auto bytes{dir.Bytes(1)};
    // The old file is there too, as after a power cut before its removal: nothing falls back to it.
    dir.Put(0, old);
    fs::remove(dir.Records(1));
    BlockTreeReader reader{OpenReader(dir)};
    // A records file gets its name only once its first batch is published and synced. One whose
    // first batch is not whole, or not published, was damaged since.
    dir.Put(1, {bytes.begin(), bytes.end() - kernel::BLOCK_TREE_PUBLISH_MARKER_SIZE});
    CheckOpenThrows(dir, "records.1 is corrupt: it holds no publish marker");
    BOOST_CHECK_EXCEPTION(reader.Refresh({}, {}, {}), BlockTreeStoreError, HasReason{"records.1 is corrupt: it holds no publish marker"});
    // Only a header: the file id in it is no marker.
    dir.Put(1, {bytes.begin(), bytes.begin() + kernel::BLOCK_TREE_HEADER_SIZE});
    CheckOpenThrows(dir, "records.1 is corrupt: it holds no publish marker");
    dir.Put(1, {bytes.begin(), bytes.begin() + 10});
    CheckOpenThrows(dir, "records.1 is corrupt: header too short");
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(failed_read_is_not_the_end_of_the_file)
{
    // A directory opens but cannot be read. Taken for the end of the file, good data could be cut off.
    fs::create_directories(dir.Records(0));
    CheckOpenThrows(dir, "records.0 cannot be read at offset 0");
}
#endif

BOOST_AUTO_TEST_CASE(at_most_two_records_files)
{
    // The writer makes a new file only where the store's is the only one.
    {
        auto store{Open(dir)};
        Write(store, 0, 2);
        // A file an earlier rewrite left, which cannot be removed now: here a directory of its name
        // with a file in it, as a file a reader holds open is on Windows.
        BOOST_CHECK(Rewrite(store, 0, 2));
        fs::create_directories(dir.Records(0) / "held");
        BOOST_CHECK(!Rewrite(store, 0, 2, 9));
        BOOST_CHECK_EQUAL(OnDisk{dir}.file_number, 1U);
        BOOST_CHECK(!dir.Has(2));
        // Once it can be removed, the rewrite goes on.
        fs::remove(dir.Records(0) / "held");
        fs::remove(dir.Records(0));
        BOOST_CHECK(Rewrite(store, 0, 2, 9));
        BOOST_CHECK_EQUAL(OnDisk{dir}.file_number, 2U);
    }
    // A file below the store is left over from a rewrite or a wipe, whatever it holds.
    dir.Put(1, {});
    BOOST_CHECK_EQUAL(Open(dir).loaded.blocks.at(0).nStatus, 9U);
    BOOST_CHECK(!dir.Has(1));
    // A file above the store that names another number than its name says.
    dir.Put(3, dir.Bytes(2));
    CheckOpenThrows(dir, "records.3 names records file 2");
    // More than two files is not what a store leaves.
    dir.Put(0, {});
    BOOST_CHECK_EXCEPTION(Open(dir), BlockTreeStoreError, HasReason{"holds 3 records files"});
}

BOOST_AUTO_TEST_CASE(format_version)
{
    {
        auto store{Open(dir)};
        Write(store, 0, 1);
    }
    // A whole header of version 2, as a later version would write: neither open nor removed.
    constexpr size_t HEADER_CRC_AT{kernel::BLOCK_TREE_HEADER_SIZE - 4};
    auto bytes{dir.Bytes(0)};
    // The version is after the 4-byte magic.
    bytes[4] = 2;
    const uint32_t crc{crc32c_extend(0, UCharCast(bytes.data()), HEADER_CRC_AT)};
    WriteLE32(UCharCast(bytes.data() + HEADER_CRC_AT), crc);
    dir.Put(0, bytes);
    CheckOpenThrows(dir, "records.0 is of format version 2, not 1");
    BOOST_CHECK(dir.Has(0));
}

BOOST_AUTO_TEST_CASE(one_writer_in_a_process)
{
    {
        auto store{Open(dir)};
        // A second writer is kept out, under another spelling of the directory too.
        BOOST_CHECK_EXCEPTION(Open(dir), BlockTreeStoreError, HasReason{"is open to write in this process already"});
        const Dir other_spelling{dir.path / ".." / "blocktree"};
        BOOST_CHECK_EXCEPTION(Open(other_spelling), BlockTreeStoreError, HasReason{"is open to write in this process already"});
        // The writer kept out took nothing from the one that is open.
        Write(store, 0, 1);
    }
    // Once the writer is gone, the store opens again.
    auto store{Open(dir)};
    BOOST_CHECK_EQUAL(store.loaded.blocks.size(), 1U);
}

BOOST_AUTO_TEST_CASE(reader_beside_writer)
{
    fs::create_directories(dir.path);
    BOOST_CHECK_EXCEPTION(OpenReader(dir), BlockTreeStoreError, HasReason{"no store is published"});
    auto store{Open(dir)};
    Write(store, 0, 3);
    Records loaded;
    BlockTreeReader reader{dir.path, loaded.BlockFn(), loaded.FileFn()};
    BOOST_CHECK_EQUAL(loaded.blocks.size(), 3U);

    Records records;
    BOOST_CHECK(Refresh(reader, records) == BlockTreeRefresh::Unchanged);

    Write(store, 3, 5);
    store.WriteReindexing(true);
    BOOST_CHECK(Refresh(reader, records) == BlockTreeRefresh::Appended);
    BOOST_CHECK_EQUAL(records.blocks.size(), 2U);
    BOOST_CHECK(reader.Flags().reindexing);

    BOOST_CHECK(Rewrite(store, 0, 5, 9));
#ifdef WIN32
    // The reader holds the file of its view open, which the system does not remove; the next open does.
    BOOST_CHECK(dir.Has(0));
#else
    BOOST_CHECK(!dir.Has(0));
#endif
    // The view is the one before, until a refresh takes the new file.
    BOOST_CHECK_EQUAL(records.blocks.size(), 2U);
    BOOST_CHECK(Refresh(reader, records) == BlockTreeRefresh::Reloaded);
    BOOST_CHECK_EQUAL(records.blocks.size(), 5U);
    BOOST_CHECK_EQUAL(records.blocks.at(0).nStatus, 9U);
    BOOST_CHECK(reader.Flags().reindexing);
}

BOOST_AUTO_TEST_CASE(reader_does_not_go_back)
{
    {
        auto store{Open(dir)};
        Write(store, 0, 2);
        Write(store, 2, 4);
    }
    Records seen;
    BlockTreeReader reader{dir.path, seen.BlockFn(), seen.FileFn()};
    BOOST_CHECK_EQUAL(seen.blocks.size(), 4U);
    // The file is now shorter than what the reader has seen.
    dir.CutMarker(0);
    BOOST_CHECK(Refresh(reader, seen) == BlockTreeRefresh::Unchanged);
    // The open of the writer appends the marker again, where it was.
    auto store{Open(dir)};
    BOOST_CHECK(Refresh(reader, seen) == BlockTreeRefresh::Unchanged);
    Write(store, 4, 5);
    Records added;
    BOOST_CHECK(Refresh(reader, added) == BlockTreeRefresh::Appended);
    BOOST_CHECK_EQUAL(added.blocks.size(), 1U);
    BOOST_CHECK(added.blocks.contains(4));
}

BOOST_AUTO_TEST_CASE(reader_is_done_after_a_throw)
{
    auto store{Open(dir)};
    Write(store, 0, 3);
    BlockTreeReader reader{dir.path, {}, {}};
    // A callback that throws partway, as one that runs out of memory would: what it took is not
    // what the view holds any more.
    Write(store, 3, 5);
    size_t handed{0};
    const auto full_at_two{[&](const CDiskBlockIndex&) {
        if (++handed == 2) throw std::runtime_error{"full"};
    }};
    BOOST_CHECK_THROW(reader.Refresh({}, full_at_two, {}), std::runtime_error);
    Write(store, 5, 6);
    BOOST_CHECK_EXCEPTION(reader.Refresh({}, {}, {}), BlockTreeStoreError, HasReason{"take a new reader"});
}

BOOST_AUTO_TEST_CASE(reader_thread_beside_writer_thread)
{
    auto store{Open(dir)};
    BlockTreeReader reader{dir.path, {}, {}};
    std::atomic<bool> done{false};
    int rewrites{0};
    std::thread writer{[&] {
        for (int32_t height{0}; height < 300; ++height) {
            Write(store, height, height + 1);
            if (height % 60 == 59 && Rewrite(store, 0, height + 1)) ++rewrites;
        }
        done = true;
    }};
    Records records;
    size_t seen{0};
    bool ok{true};
    while (true) {
        const bool last{done};
        Refresh(reader, records);
        // A view never goes back, and holds every block up to the highest it holds.
        ok = ok && records.blocks.size() >= seen;
        seen = records.blocks.size();
        ok = ok && (records.blocks.empty() || records.blocks.size() == size_t(records.blocks.rbegin()->first) + 1);
        if (last) break;
    }
    writer.join();
    BOOST_CHECK(ok);
#ifdef WIN32
    // Where the reader still held the file of its view, which the system does not remove, a rewrite
    // waited; the first one has nothing to wait for.
    BOOST_CHECK_GE(rewrites, 1);
#else
    BOOST_CHECK_EQUAL(rewrites, 5);
#endif
    BOOST_CHECK_EQUAL(records.blocks.size(), 300U);
}

#ifdef WIN32
BOOST_AUTO_TEST_CASE(reader_waits_for_a_file_in_use)
{
    {
        auto store{Open(dir)};
        Write(store, 0, 3);
    }
    // Held open without sharing, as the system holds a file while it renames or removes it.
    const HANDLE held{::CreateFileW(dir.Records(0).c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    BOOST_REQUIRE(held != INVALID_HANDLE_VALUE);
    BOOST_CHECK_THROW(BlockTreeRecordsReader::Open(dir.path, 0), kernel::BlockTreeFileInUseError);
    std::thread release{[&] {
        UninterruptibleSleep(std::chrono::milliseconds{100});
        ::CloseHandle(held);
    }};
    Records records;
    BOOST_CHECK_NO_THROW(records = ReadAll(dir));
    release.join();
    BOOST_CHECK_EQUAL(records.blocks.size(), 3U);
}
#endif

BOOST_AUTO_TEST_SUITE_END()
