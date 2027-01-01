// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/blocktreeformat.h>

#include <chain.h>
#include <crc32c/include/crc32c/crc32c.h>
#include <crypto/common.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <tinyformat.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

using kernel::BLOCK_TREE_COMMIT_RECORD_SIZE;
using kernel::BLOCK_TREE_HEADER_SIZE;
using kernel::BLOCK_TREE_PUBLISH_MARKER_SIZE;
using kernel::BlockTreeBatchEncoder;
using kernel::BlockTreeBatchInfo;
using kernel::BlockTreeFlags;
using kernel::BlockTreeRecordsDecoder;
using kernel::BlockTreeRecordsHeader;
using kernel::CBlockFileInfo;
using kernel::DiskBlockFileInfo;
using DecoderResult = BlockTreeRecordsDecoder::Result;

namespace {
constexpr std::array<std::byte, BLOCK_TREE_PUBLISH_MARKER_SIZE> FILE_ID{
    std::byte{0x88}, std::byte{0x77}, std::byte{0x66}, std::byte{0x55},
    std::byte{0x44}, std::byte{0x33}, std::byte{0x22}, std::byte{0x11}};
//! The id of another file.
constexpr std::array<std::byte, BLOCK_TREE_PUBLISH_MARKER_SIZE> OTHER_FILE_ID{std::byte{0x89}};
const BlockTreeRecordsHeader FILE_HEADER{.file_id = FILE_ID, .file_number = 7};

//! A block whose record has the same size for every height below 127.
CDiskBlockIndex Block(int height)
{
    CDiskBlockIndex block;
    block.nHeight = height;
    block.nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO;
    block.nTx = unsigned(height) + 1;
    block.nFile = height / 10;
    block.nDataPos = 1000 + uint64_t(height);
    block.nUndoPos = 500 + uint64_t(height);
    block.nVersion = 0x20000000;
    block.hashPrev = uint256{uint8_t(height)};
    block.hashMerkleRoot = uint256{uint8_t(height + 1)};
    block.nTime = 1'700'000'000 + uint32_t(height);
    block.nBits = 0x1d00ffff;
    block.nNonce = uint32_t(height) * 7;
    return block;
}

CBlockFileInfo File()
{
    CBlockFileInfo info;
    info.nBlocks = 3;
    info.nSize = 1000;
    info.nUndoSize = 500;
    info.nHeightFirst = 1;
    info.nHeightLast = 3;
    info.nTimeFirst = 10;
    info.nTimeLast = 30;
    return info;
}

//! The checksum of a record at `offset` in the records file with `header`: a crc32c over the file
//! id and `offset`, then `bytes`.
uint32_t RecordCrc(const BlockTreeRecordsHeader& header, uint64_t offset, std::span<const std::byte> bytes)
{
    std::array<std::byte, 16> before;
    std::ranges::copy(header.file_id, before.begin());
    WriteLE64(before.data() + 8, offset);
    const uint32_t crc{crc32c_extend(0, UCharCast(before.data()), before.size())};
    return crc32c_extend(crc, UCharCast(bytes.data()), bytes.size());
}

//! What checking records from the start of some bytes found.
struct Scan {
    std::vector<BlockTreeBatchInfo> batches;
    std::vector<CDiskBlockIndex> blocks;
    std::vector<DiskBlockFileInfo> files;
    //! Where checking stopped: at the invalid or incomplete record, or at the end.
    uint64_t offset{0};
    std::string fault;
};

//! Records as they follow the header of the file with FILE_HEADER.
struct Records {
    uint64_t start{BLOCK_TREE_HEADER_SIZE};
    std::vector<std::byte> bytes;

    uint64_t End() const { return start + bytes.size(); }

    //! Append a batch: `add` adds its records to the encoder.
    template <typename Add>
    void Append(Add add, uint64_t generation, BlockTreeFlags flags = {})
    {
        BlockTreeBatchEncoder encoder{FILE_HEADER, End()};
        add(encoder, bytes);
        encoder.Commit(bytes, generation, flags);
    }

    //! Append a batch of `blocks` block records, from height `first` on, and one file record.
    void Batch(uint64_t generation, int blocks, BlockTreeFlags flags = {}, int first = 10)
    {
        Append([&](BlockTreeBatchEncoder& encoder, std::vector<std::byte>& out) {
            for (int i{0}; i < blocks; ++i) encoder.Add(out, Block(first + i));
            encoder.Add(out, DiskBlockFileInfo{.block_file_number = int32_t(generation), .info = File()});
        }, generation, flags);
    }

    void Published() { bytes.insert(bytes.end(), FILE_ID.begin(), FILE_ID.end()); }

    //! Check the bytes as the first records of the file with `header`.
    Scan Check(const BlockTreeRecordsHeader& header = FILE_HEADER) const
    {
        Scan scan;
        BlockTreeRecordsDecoder decoder{header};
        for (;;) {
            scan.offset = decoder.Offset();
            switch (decoder.Next(std::span{bytes}.subspan(size_t(scan.offset - BLOCK_TREE_HEADER_SIZE)))) {
            case DecoderResult::MORE:
                return scan;
            case DecoderResult::FAULT:
                scan.fault = decoder.Fault();
                return scan;
            case DecoderResult::BLOCK:
                scan.blocks.push_back(decoder.Block());
                break;
            case DecoderResult::FILE:
                scan.files.push_back(decoder.File());
                break;
            case DecoderResult::COMMIT:
                scan.batches.push_back(*decoder.CommittedBatch());
                break;
            case DecoderResult::PUBLISHED:
                break;
            }
        }
    }
};
} // namespace

BOOST_AUTO_TEST_SUITE(blocktreeformat_tests)

BOOST_AUTO_TEST_CASE(header)
{
    const auto bytes{kernel::EncodeBlockTreeRecordsHeader(FILE_HEADER)};
    const auto decoded{kernel::DecodeBlockTreeRecordsHeader(bytes)};
    BOOST_REQUIRE(decoded);
    BOOST_CHECK(*decoded == FILE_HEADER);
    BOOST_CHECK(std::ranges::equal(std::span{bytes}.first(4), std::as_bytes(std::span{"bltr", 4})));
    BOOST_CHECK(std::ranges::equal(FILE_ID, std::span{bytes}.subspan(8, FILE_ID.size())));

    auto magic{bytes};
    magic[0] = std::byte{'x'};
    const auto magic_err{kernel::DecodeBlockTreeRecordsHeader(magic)};
    BOOST_REQUIRE(!magic_err);
    BOOST_CHECK_EQUAL(magic_err.error().reason, "bad header magic");
    BOOST_CHECK(magic_err.error().kind == kernel::BlockTreeHeaderError::Kind::CORRUPT);

    // Every byte after the magic, which is checked before the checksum.
    constexpr size_t HEADER_CRC_AT{BLOCK_TREE_HEADER_SIZE - 4};
    for (size_t i{4}; i < HEADER_CRC_AT; ++i) {
        auto flipped{bytes};
        flipped[i] ^= std::byte{1};
        const auto err{kernel::DecodeBlockTreeRecordsHeader(flipped)};
        BOOST_REQUIRE(!err);
        BOOST_CHECK_EQUAL(err.error().reason, "header checksum mismatch");
        BOOST_CHECK(err.error().kind == kernel::BlockTreeHeaderError::Kind::CORRUPT);
    }

    // Version 2 with a valid checksum: a later format, not corruption.
    auto other_version{bytes};
    other_version[4] = std::byte{2};
    const uint32_t crc{crc32c_extend(0, UCharCast(other_version.data()), HEADER_CRC_AT)};
    WriteLE32(std::span{other_version}.last(4).data(), crc);
    const auto version_err{kernel::DecodeBlockTreeRecordsHeader(other_version)};
    BOOST_REQUIRE(!version_err);
    BOOST_CHECK(version_err.error().kind == kernel::BlockTreeHeaderError::Kind::UNSUPPORTED_VERSION);
}

BOOST_AUTO_TEST_CASE(batches_round_trip)
{
    Records records;
    records.Batch(1, 3, {.reindexing = true, .pruned = false});
    records.Published();
    records.Batch(2, 0, {.reindexing = false, .pruned = true});
    records.Published();

    const auto scan{records.Check()};
    BOOST_CHECK_EQUAL(scan.fault, "");
    BOOST_CHECK_EQUAL(scan.offset, records.End());
    BOOST_REQUIRE_EQUAL(scan.batches.size(), 2U);
    BOOST_CHECK_EQUAL(scan.batches[0].generation, 1U);
    BOOST_CHECK_EQUAL(scan.batches[0].records, 4U);
    BOOST_CHECK(scan.batches[0].flags == (BlockTreeFlags{.reindexing = true, .pruned = false}));
    BOOST_CHECK(scan.batches[1].flags == (BlockTreeFlags{.reindexing = false, .pruned = true}));

    BOOST_REQUIRE_EQUAL(scan.blocks.size(), 3U);
    for (int i{0}; i < 3; ++i) BOOST_CHECK(scan.blocks[i] == Block(10 + i));
    BOOST_REQUIRE_EQUAL(scan.files.size(), 2U);
    BOOST_CHECK_EQUAL(scan.files[0].block_file_number, 1);
    BOOST_CHECK(scan.files[0].info == File());
    BOOST_CHECK_EQUAL(scan.files[1].block_file_number, 2);
}

BOOST_AUTO_TEST_CASE(record_layout)
{
    // Every field sits where the format says; a payload is the value as Core serializes it.
    Records records;
    records.Append([](BlockTreeBatchEncoder& encoder, std::vector<std::byte>& out) {
        encoder.Add(out, Block(5));
        encoder.Add(out, DiskBlockFileInfo{.block_file_number = 3, .info = File()});
    }, 9, {.reindexing = false, .pruned = true});
    DataStream block;
    block << Block(5);
    DataStream file;
    file << VARINT_MODE(int32_t{3}, VarIntMode::NONNEGATIVE_SIGNED) << File();
    const std::span<const std::byte> bytes{records.bytes};
    BOOST_REQUIRE_EQUAL(bytes.size(), (2 + block.size() + 4) + (2 + file.size() + 4) + BLOCK_TREE_COMMIT_RECORD_SIZE);
    const auto block_record{bytes.first(2 + block.size() + 4)};
    const auto file_record{bytes.subspan(block_record.size(), 2 + file.size() + 4)};
    const auto commit{bytes.last<BLOCK_TREE_COMMIT_RECORD_SIZE>()};

    BOOST_CHECK_EQUAL(uint8_t(block_record[0]), 1);
    BOOST_CHECK_EQUAL(uint8_t(block_record[1]), block.size());
    BOOST_CHECK(std::ranges::equal(block, block_record.subspan(2, block.size())));
    BOOST_CHECK_EQUAL(uint8_t(file_record[0]), 2);
    BOOST_CHECK_EQUAL(uint8_t(file_record[1]), file.size());
    BOOST_CHECK(std::ranges::equal(file, file_record.subspan(2, file.size())));

    // Over both records, each without its own checksum.
    uint32_t batch_crc{crc32c_extend(0, UCharCast(block_record.data()), block_record.size() - 4)};
    batch_crc = crc32c_extend(batch_crc, UCharCast(file_record.data()), file_record.size() - 4);
    BOOST_CHECK_EQUAL(uint8_t(commit[0]), 3);
    BOOST_CHECK_EQUAL(ReadLE64(commit.data() + 1), 9U);
    BOOST_CHECK_EQUAL(ReadLE32(commit.data() + 9), 2U);
    BOOST_CHECK_EQUAL(uint8_t(commit[13]), 2);
    BOOST_CHECK_EQUAL(ReadLE32(commit.data() + 14), batch_crc);

    // The commit record read on its own, which is valid only at its offset.
    const uint64_t offset{records.End() - BLOCK_TREE_COMMIT_RECORD_SIZE};
    const auto info{kernel::DecodeBlockTreeCommitRecord(commit, FILE_HEADER, offset)};
    BOOST_REQUIRE(info);
    BOOST_CHECK_EQUAL(info->generation, 9U);
    BOOST_CHECK_EQUAL(info->records, 2U);
    BOOST_CHECK(info->flags == (BlockTreeFlags{.reindexing = false, .pruned = true}));
    BOOST_CHECK_EQUAL(info->batch_crc, batch_crc);
    BOOST_CHECK_EQUAL(info->end, records.End());
    BOOST_CHECK(!kernel::DecodeBlockTreeCommitRecord(commit, FILE_HEADER, offset + 1));
}

BOOST_AUTO_TEST_CASE(length_bounds)
{
    CDiskBlockIndex smallest;
    CDiskBlockIndex largest;
    largest.nHeight = std::numeric_limits<int>::max();
    largest.nStatus = std::numeric_limits<uint32_t>::max();
    largest.nTx = std::numeric_limits<unsigned>::max();
    largest.nFile = std::numeric_limits<int>::max();
    largest.nDataPos = std::numeric_limits<uint64_t>::max();
    largest.nUndoPos = std::numeric_limits<uint64_t>::max();

    DiskBlockFileInfo smallest_file;
    DiskBlockFileInfo largest_file{.block_file_number = std::numeric_limits<int32_t>::max(), .info = {}};
    CBlockFileInfo& info{largest_file.info};
    info.nBlocks = info.nHeightFirst = info.nHeightLast = std::numeric_limits<uint32_t>::max();
    info.nSize = info.nUndoSize = info.nTimeFirst = info.nTimeLast = std::numeric_limits<uint64_t>::max();

    // The smallest and the largest payloads round trip.
    Records records;
    records.Append([&](BlockTreeBatchEncoder& encoder, std::vector<std::byte>& out) {
        encoder.Add(out, smallest);
        encoder.Add(out, largest);
        encoder.Add(out, smallest_file);
        encoder.Add(out, largest_file);
    }, 1);
    const auto scan{records.Check()};
    BOOST_CHECK_EQUAL(scan.fault, "");
    BOOST_REQUIRE_EQUAL(scan.blocks.size(), 2U);
    BOOST_CHECK(scan.blocks[0] == smallest);
    BOOST_CHECK(scan.blocks[1] == largest);
    BOOST_REQUIRE_EQUAL(scan.files.size(), 2U);
    BOOST_CHECK(scan.files[0].info == smallest_file.info);
    BOOST_CHECK(scan.files[1].info == largest_file.info);

    // A length outside of them is rejected at once, without waiting for that many bytes.
    for (const auto& [type, length] : std::array<std::pair<uint8_t, uint8_t>, 4>{{
             {1, uint8_t(GetSerializeSize(smallest) - 1)}, {1, uint8_t(GetSerializeSize(largest) + 1)},
             {2, uint8_t(GetSerializeSize(smallest_file) - 1)}, {2, uint8_t(GetSerializeSize(largest_file) + 1)},
         }}) {
        Records junk;
        junk.bytes = {std::byte{type}, std::byte{length}};
        const auto err{junk.Check()};
        BOOST_CHECK_EQUAL(err.fault, strprintf("invalid length %u for record type %u", length, type));
        BOOST_CHECK_EQUAL(err.offset, junk.start);
    }
}

BOOST_AUTO_TEST_CASE(record_that_does_not_decode)
{
    // A valid checksum and length, but one byte too many or too few for the value.
    DataStream block;
    block << Block(1);
    for (const size_t size : {block.size() + 1, block.size() - 1}) {
        Records records;
        records.bytes = {std::byte{1}, std::byte(size)};
        records.bytes.insert(records.bytes.end(), block.begin(), block.end());
        records.bytes.resize(2 + size);
        const uint32_t crc{RecordCrc(FILE_HEADER, records.start, records.bytes)};
        records.bytes.resize(2 + size + 4);
        WriteLE32(std::span{records.bytes}.last(4).data(), crc);
        BOOST_CHECK_EQUAL(records.Check().fault, "a record that does not decode");
    }
}

BOOST_AUTO_TEST_CASE(records_valid_only_where_written)
{
    Records records;
    records.Batch(1, 2);
    BOOST_CHECK_EQUAL(records.Check({.file_id = OTHER_FILE_ID, .file_number = 7}).fault, "record checksum mismatch");

    // Written for one byte further on than where Check() reads it.
    Records moved;
    moved.start = BLOCK_TREE_HEADER_SIZE + 1;
    moved.Batch(1, 2);
    BOOST_CHECK_EQUAL(moved.Check().fault, "record checksum mismatch");

    // A flipped bit anywhere in the batch.
    for (size_t i{0}; i < records.bytes.size(); ++i) {
        Records flipped{records};
        flipped.bytes[i] ^= std::byte{0x10};
        const auto scan{flipped.Check()};
        BOOST_CHECK(scan.batches.empty());
        BOOST_CHECK(!scan.fault.empty());
    }
}

BOOST_AUTO_TEST_CASE(commit_record_rules)
{
    // Values no writer writes, under a valid checksum: only the rule itself can reject them.
    Records records;
    records.Batch(1, 2);
    const uint64_t offset{records.End() - BLOCK_TREE_COMMIT_RECORD_SIZE};
    for (const auto& [at, value, fault] : std::vector<std::tuple<size_t, uint8_t, std::string>>{
             {1, 0, "batch generation 0"},
             {1, 2, "batch generation 2 after generation 0"},
             {9, 4, "record count mismatch"}, // it holds 3
             {13, 4, "unknown flags"},
         }) {
        Records changed{records};
        const auto commit{std::span{changed.bytes}.last(BLOCK_TREE_COMMIT_RECORD_SIZE)};
        commit[at] = std::byte{value};
        WriteLE32(commit.last(4).data(), RecordCrc(FILE_HEADER, offset, commit.first(commit.size() - 4)));
        BOOST_CHECK_EQUAL(changed.Check().fault, fault);
    }
    const std::array<std::byte, BLOCK_TREE_COMMIT_RECORD_SIZE> zeros{};
    const auto none{kernel::DecodeBlockTreeCommitRecord(zeros, FILE_HEADER, offset)};
    BOOST_REQUIRE(!none);
    BOOST_CHECK_EQUAL(none.error(), "record type 0 where a commit record is due");
}

BOOST_AUTO_TEST_CASE(batch_mixed_from_two_writes)
{
    // A torn batch, and the one written over it. Every record is valid where it is, so only the
    // batch checksum can tell.
    Records torn;
    torn.Batch(1, 2);
    Records mixed;
    mixed.Batch(1, 2, {}, /*first=*/100);
    // Records of the same size, so the first one of the torn batch fits in place of the other.
    BOOST_REQUIRE_EQUAL(torn.bytes.size(), mixed.bytes.size());
    std::ranges::copy(std::span{torn.bytes}.first(2 + GetSerializeSize(Block(10)) + 4), mixed.bytes.begin());
    BOOST_CHECK_EQUAL(mixed.Check().fault, "batch checksum mismatch");
}

BOOST_AUTO_TEST_CASE(publish_marker_follows_a_batch)
{
    Records batch;
    batch.Batch(1, 2);

    Records unpublished{batch};
    unpublished.Batch(2, 1);
    BOOST_CHECK_EQUAL(unpublished.Check().fault, "no publish marker after commit record");

    // The publish marker of another file.
    Records foreign{batch};
    foreign.bytes.insert(foreign.bytes.end(), OTHER_FILE_ID.begin(), OTHER_FILE_ID.end());
    BOOST_CHECK_EQUAL(foreign.Check().fault, "no publish marker after commit record");

    // Zeros, as a file that grew without its data may hold after a crash.
    Records zeros{batch};
    zeros.Published();
    zeros.bytes.resize(zeros.bytes.size() + 4096);
    BOOST_CHECK_EQUAL(zeros.Check().fault, "unknown record type 0");
}

BOOST_AUTO_TEST_CASE(incomplete_record_is_waited_for)
{
    Records records;
    records.Batch(1, 2);
    records.Published();
    records.Batch(2, 3);
    records.Published();
    records.Batch(3, 1);
    BlockTreeRecordsDecoder decoder{FILE_HEADER};
    size_t blocks{0};
    // One more byte each time: a record that is not all there is waited for, not a fault.
    for (size_t have{0}; have <= records.bytes.size(); ++have) {
        for (;;) {
            const auto result{decoder.Next(std::span{records.bytes}.first(have).subspan(size_t(decoder.Offset() - records.start)))};
            BOOST_REQUIRE(result != DecoderResult::FAULT);
            if (result == DecoderResult::MORE) break;
            if (result == DecoderResult::BLOCK) ++blocks;
        }
    }
    BOOST_CHECK_EQUAL(blocks, 6U);
    BOOST_CHECK_EQUAL(decoder.Offset(), records.End());
    BOOST_CHECK_EQUAL(decoder.CommittedBatch()->generation, 3U);
}

BOOST_AUTO_TEST_SUITE_END()
