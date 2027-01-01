// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/blocktreeformat.h>

#include <crc32c/include/crc32c/crc32c.h>
#include <crypto/common.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <tinyformat.h>
#include <util/check.h>

#include <algorithm>
#include <ios>
#include <utility>

namespace kernel {
namespace {
constexpr std::array<std::byte, 4> RECORDS_MAGIC{std::byte{'b'}, std::byte{'l'}, std::byte{'t'}, std::byte{'r'}};
constexpr uint32_t FORMAT_VERSION{1};

//! The bounds of a block record's payload, a CDiskBlockIndex. The smallest: the version (3, a fixed
//! dummy), height, status and transaction count, then the 80-byte header.
constexpr size_t MIN_BLOCK_LENGTH{3 + 1 + 1 + 1 + 80};
//! The largest: as above at their widest, plus the block file number (5) and the data and undo
//! positions (10 each).
constexpr size_t MAX_BLOCK_LENGTH{3 + 5 + 5 + 5 + 5 + 10 + 10 + 80};
//! The bounds of a file record's payload, a DiskBlockFileInfo: the block file number, then the 7
//! values of its CBlockFileInfo.
constexpr size_t MIN_FILE_LENGTH{1 + 7 * 1};
constexpr size_t MAX_FILE_LENGTH{5 + 5 + 10 + 10 + 5 + 5 + 10 + 10};

constexpr std::byte BLOCK_RECORD{1};
constexpr std::byte FILE_RECORD{2};
constexpr std::byte COMMIT_RECORD{3};

constexpr uint8_t FLAG_REINDEXING{1};
constexpr uint8_t FLAG_PRUNED{2};

constexpr size_t CRC_SIZE{4};
//! The bytes of a block or a file record around its payload: its type and length, and its checksum.
constexpr size_t DATA_RECORD_FRAME{1 + 1 + CRC_SIZE};

//! Extends the checksum `crc` by `bytes`; 0 starts a new one. Chained calls give the checksum of
//! all their bytes joined.
uint32_t Crc(uint32_t crc, std::span<const std::byte> bytes)
{
    return crc32c_extend(crc, UCharCast(bytes.data()), bytes.size());
}

//! Record checksum using `seed` (the crc32c of the file id).
uint32_t RecordCrc(uint32_t seed, uint64_t offset, std::span<const std::byte> bytes)
{
    std::array<std::byte, 8> offset_bytes;
    WriteLE64(offset_bytes.data(), offset);
    return Crc(Crc(seed, offset_bytes), bytes);
}

bool IsDataRecord(std::byte type) { return type == BLOCK_RECORD || type == FILE_RECORD; }

std::pair<size_t, size_t> LengthBounds(std::byte type)
{
    if (type == BLOCK_RECORD) return {MIN_BLOCK_LENGTH, MAX_BLOCK_LENGTH};
    if (type == FILE_RECORD) return {MIN_FILE_LENGTH, MAX_FILE_LENGTH};
    AssertUnreachable();
}

bool CrcMatches(std::span<const std::byte> record, uint32_t seed, uint64_t offset)
{
    return ReadLE32(record.last(CRC_SIZE).data()) == RecordCrc(seed, offset, record.first(record.size() - CRC_SIZE));
}

std::span<const std::byte> Payload(std::span<const std::byte> record)
{
    return record.subspan(2, record.size() - DATA_RECORD_FRAME);
}

template <typename T>
std::optional<T> DecodePayload(std::span<const std::byte> payload)
{
    try {
        SpanReader reader{payload};
        T value;
        reader >> value;
        if (!reader.empty()) return std::nullopt;
        return value;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}

} // namespace

std::array<std::byte, BLOCK_TREE_HEADER_SIZE> EncodeBlockTreeRecordsHeader(const BlockTreeRecordsHeader& header)
{
    std::array<std::byte, BLOCK_TREE_HEADER_SIZE> bytes;
    SpanWriter writer{bytes};
    writer << RECORDS_MAGIC << FORMAT_VERSION << header.file_id << header.file_number;
    writer << Crc(0, std::span{bytes}.first(BLOCK_TREE_HEADER_SIZE - CRC_SIZE));
    return bytes;
}

util::Expected<BlockTreeRecordsHeader, BlockTreeHeaderError> DecodeBlockTreeRecordsHeader(std::span<const std::byte, BLOCK_TREE_HEADER_SIZE> bytes)
{
    std::array<std::byte, 4> magic;
    uint32_t version;
    BlockTreeRecordsHeader header;
    uint32_t crc;
    SpanReader{bytes} >> magic >> version >> header.file_id >> header.file_number >> crc;
    if (magic != RECORDS_MAGIC) {
        return util::Unexpected{BlockTreeHeaderError{BlockTreeHeaderError::Kind::CORRUPT, "bad header magic"}};
    }
    if (crc != Crc(0, bytes.first(BLOCK_TREE_HEADER_SIZE - CRC_SIZE))) {
        return util::Unexpected{BlockTreeHeaderError{BlockTreeHeaderError::Kind::CORRUPT, "header checksum mismatch"}};
    }
    // Only after the checksum, so that a damaged version is reported as corruption.
    if (version != FORMAT_VERSION) {
        return util::Unexpected{BlockTreeHeaderError{BlockTreeHeaderError::Kind::UNSUPPORTED_VERSION, strprintf("is of format version %u, not %u", version, FORMAT_VERSION)}};
    }
    return header;
}

BlockTreeBatchEncoder::BlockTreeBatchEncoder(const BlockTreeRecordsHeader& header, uint64_t offset)
    : m_seed{Crc(0, header.file_id)}, m_offset{offset}
{
}

template <typename Value>
void BlockTreeBatchEncoder::Append(std::vector<std::byte>& out, std::byte type, const Value& value)
{
    const size_t length{static_cast<size_t>(GetSerializeSize(value))};
    const auto [min, max]{LengthBounds(type)};
    Assert(length >= min && length <= max);
    const size_t at{out.size()};
    const size_t record_size{DATA_RECORD_FRAME + length};
    out.resize(at + record_size);
    SpanWriter writer{std::span{out}.subspan(at)};
    writer << type << uint8_t(length) << value;
    const auto written{std::span{out}.subspan(at, record_size - CRC_SIZE)};
    m_batch_crc = Crc(m_batch_crc, written);
    writer << RecordCrc(m_seed, m_offset, written);
    m_offset += record_size;
    ++m_records;
}

void BlockTreeBatchEncoder::Add(std::vector<std::byte>& out, const CDiskBlockIndex& block)
{
    Append(out, BLOCK_RECORD, block);
}

void BlockTreeBatchEncoder::Add(std::vector<std::byte>& out, const DiskBlockFileInfo& file)
{
    Assert(file.block_file_number >= 0);
    Append(out, FILE_RECORD, file);
}

BlockTreeBatchInfo BlockTreeBatchEncoder::Commit(std::vector<std::byte>& out, uint64_t generation, const BlockTreeFlags& flags)
{
    const size_t at{out.size()};
    out.resize(at + BLOCK_TREE_COMMIT_RECORD_SIZE);
    const uint8_t flag_bits((flags.reindexing ? FLAG_REINDEXING : 0) | (flags.pruned ? FLAG_PRUNED : 0));
    SpanWriter writer{std::span{out}.subspan(at)};
    writer << COMMIT_RECORD << generation << m_records << flag_bits << m_batch_crc;
    writer << RecordCrc(m_seed, m_offset, std::span{out}.subspan(at, BLOCK_TREE_COMMIT_RECORD_SIZE - CRC_SIZE));
    m_offset += BLOCK_TREE_COMMIT_RECORD_SIZE;
    return {.generation = generation, .flags = flags, .records = m_records, .batch_crc = m_batch_crc, .end = m_offset};
}

util::Expected<BlockTreeBatchInfo, std::string> DecodeBlockTreeCommitRecord(std::span<const std::byte, BLOCK_TREE_COMMIT_RECORD_SIZE> bytes, const BlockTreeRecordsHeader& header, uint64_t offset)
{
    if (bytes[0] != COMMIT_RECORD) return util::Unexpected{strprintf("record type %u where a commit record is due", uint8_t(bytes[0]))};
    if (!CrcMatches(bytes, Crc(0, header.file_id), offset)) return util::Unexpected{std::string{"record checksum mismatch"}};
    BlockTreeBatchInfo info;
    uint8_t flags;
    SpanReader{bytes.subspan(1)} >> info.generation >> info.records >> flags >> info.batch_crc;
    if (info.generation == 0) return util::Unexpected{std::string{"batch generation 0"}};
    if (flags & ~(FLAG_REINDEXING | FLAG_PRUNED)) return util::Unexpected{std::string{"unknown flags"}};
    info.flags = {.reindexing = (flags & FLAG_REINDEXING) != 0, .pruned = (flags & FLAG_PRUNED) != 0};
    info.end = offset + BLOCK_TREE_COMMIT_RECORD_SIZE;
    return info;
}

BlockTreeRecordsDecoder::BlockTreeRecordsDecoder(const BlockTreeRecordsHeader& header, uint64_t offset, uint64_t generation)
    : m_header{header}, m_seed{Crc(0, header.file_id)}, m_offset{offset}, m_generation{generation}
{
}

BlockTreeRecordsDecoder::Result BlockTreeRecordsDecoder::Fail(std::string reason)
{
    m_fault = std::move(reason);
    return Result::FAULT;
}

BlockTreeRecordsDecoder::Result BlockTreeRecordsDecoder::NextMarker(std::span<const std::byte> bytes)
{
    if (bytes.size() < BLOCK_TREE_PUBLISH_MARKER_SIZE) return Result::MORE;
    if (!std::ranges::equal(bytes.first(BLOCK_TREE_PUBLISH_MARKER_SIZE), m_header.file_id)) {
        return Fail("no publish marker after commit record");
    }
    m_offset += BLOCK_TREE_PUBLISH_MARKER_SIZE;
    m_awaits_marker = false;
    return Result::PUBLISHED;
}

BlockTreeRecordsDecoder::Result BlockTreeRecordsDecoder::NextData(std::span<const std::byte> bytes)
{
    if (bytes.size() < 2) return Result::MORE;
    const std::byte type{bytes[0]};
    const size_t length{uint8_t(bytes[1])};
    const auto [min, max]{LengthBounds(type)};
    if (length < min || length > max) return Fail(strprintf("invalid length %u for record type %u", length, uint8_t(type)));
    const size_t size{DATA_RECORD_FRAME + length};
    if (bytes.size() < size) return Result::MORE;
    const auto record{bytes.first(size)};
    if (!CrcMatches(record, m_seed, m_offset)) return Fail("record checksum mismatch");
    Result result;
    if (type == BLOCK_RECORD) {
        auto block{DecodePayload<CDiskBlockIndex>(Payload(record))};
        if (!block) return Fail("a record that does not decode");
        m_block = std::move(*block);
        result = Result::BLOCK;
    } else if (type == FILE_RECORD) {
        auto file{DecodePayload<DiskBlockFileInfo>(Payload(record))};
        if (!file) return Fail("a record that does not decode");
        m_file = *file;
        result = Result::FILE;
    } else {
        AssertUnreachable();
    }
    m_batch_crc = Crc(m_batch_crc, record.first(size - CRC_SIZE));
    ++m_records;
    m_offset += size;
    return result;
}

BlockTreeRecordsDecoder::Result BlockTreeRecordsDecoder::NextCommit(std::span<const std::byte> bytes)
{
    if (bytes.size() < BLOCK_TREE_COMMIT_RECORD_SIZE) return Result::MORE;
    const auto batch{DecodeBlockTreeCommitRecord(bytes.first<BLOCK_TREE_COMMIT_RECORD_SIZE>(), m_header, m_offset)};
    if (!batch) return Fail(batch.error());
    if (batch->batch_crc != m_batch_crc) return Fail("batch checksum mismatch");
    if (batch->records != m_records) return Fail("record count mismatch");
    if (batch->generation != m_generation + 1) return Fail(strprintf("batch generation %u after generation %u", batch->generation, m_generation));
    m_committed_batch = *batch;
    m_generation = batch->generation;
    m_offset = batch->end;
    m_batch_crc = 0;
    m_records = 0;
    m_awaits_marker = true;
    return Result::COMMIT;
}

BlockTreeRecordsDecoder::Result BlockTreeRecordsDecoder::Next(std::span<const std::byte> bytes)
{
    m_fault.clear();
    if (bytes.empty()) return Result::MORE;
    // A publish marker has no type byte: only its place, after a commit record, tells what it is.
    if (m_awaits_marker) return NextMarker(bytes);
    const std::byte type{bytes[0]};
    if (IsDataRecord(type)) return NextData(bytes);
    if (type == COMMIT_RECORD) return NextCommit(bytes);
    return Fail(strprintf("unknown record type %u", uint8_t(type)));
}
} // namespace kernel
