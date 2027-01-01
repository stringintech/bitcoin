// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_BLOCKTREEFORMAT_H
#define BITCOIN_KERNEL_BLOCKTREEFORMAT_H

#include <chain.h>
#include <serialize.h>
#include <util/expected.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

/**
 * The byte format of the records files of the block tree store.
 *
 * A records file is a header and then batches. A batch is any number of block and file records,
 * one commit record, and the publish marker. A record starts with its type, one byte (the number
 * first on its line below); the size of each other field, in bytes, is in parentheses:
 *
 *   header         = magic (4) | version (4) | file id (8) | file number (8) | crc32c (4)
 *   block record   = 1 | length (1) | CDiskBlockIndex (length) | crc32c (4)
 *   file record    = 2 | length (1) | DiskBlockFileInfo (length) | crc32c (4)
 *   commit record  = 3 | generation (8) | records (4) | flags (1) | crc32c of the batch (4) |
 *                    crc32c (4)
 *   publish marker = file id (8)
 *
 * Fixed-width integers are little-endian. The magic is the ASCII bytes "bltr" and the version is 1.
 * In the flags, bit 0 (1) is reindexing and bit 1 (2) is pruned; all other bits are 0.
 *
 * The file id is random bytes, chosen anew for every records file. A publish marker says that
 * everything before it in the file was synced.
 *
 * A file may hold several records for the same block hash or block file number; the latest one
 * replaces the earlier ones. Block and file records have a maximum length.
 *
 * All checksums are crc32c. The header checksum covers the 24 bytes before it. A record checksum
 * covers file id (8) | offset of the record (8) | the record up to its checksum, so a record is
 * valid only where it was written. The batch checksum covers the block and file records of the
 * batch, in order, without their checksums.
 *
 * The generations of the batches in a file are consecutive, from 1.
 */
namespace kernel {
//! What is kept of one block file (blk?????.dat) and its undo file (rev?????.dat).
class CBlockFileInfo
{
public:
    uint32_t nBlocks{};      //!< number of blocks stored in file
    uint64_t nSize{};        //!< number of used bytes of block file
    uint64_t nUndoSize{};    //!< number of used bytes in the undo file
    uint32_t nHeightFirst{}; //!< lowest height of block in file
    uint32_t nHeightLast{};  //!< highest height of block in file
    uint64_t nTimeFirst{};   //!< earliest time of block in file
    uint64_t nTimeLast{};    //!< latest time of block in file

    SERIALIZE_METHODS(CBlockFileInfo, obj)
    {
        READWRITE(VARINT(obj.nBlocks));
        READWRITE(VARINT(obj.nSize));
        READWRITE(VARINT(obj.nUndoSize));
        READWRITE(VARINT(obj.nHeightFirst));
        READWRITE(VARINT(obj.nHeightLast));
        READWRITE(VARINT(obj.nTimeFirst));
        READWRITE(VARINT(obj.nTimeLast));
    }

    CBlockFileInfo() = default;

    std::string ToString() const;

    /** update statistics (does not update nSize) */
    void AddBlock(unsigned int nHeightIn, uint64_t nTimeIn)
    {
        if (nBlocks == 0 || nHeightFirst > nHeightIn)
            nHeightFirst = nHeightIn;
        if (nBlocks == 0 || nTimeFirst > nTimeIn)
            nTimeFirst = nTimeIn;
        nBlocks++;
        if (nHeightIn > nHeightLast)
            nHeightLast = nHeightIn;
        if (nTimeIn > nTimeLast)
            nTimeLast = nTimeIn;
    }

    friend bool operator==(const CBlockFileInfo&, const CBlockFileInfo&) = default;
};

//! The payload of a file record: a block file's number and its info.
struct DiskBlockFileInfo {
    int32_t block_file_number{0};
    CBlockFileInfo info;

    SERIALIZE_METHODS(DiskBlockFileInfo, obj) { READWRITE(VARINT_MODE(obj.block_file_number, VarIntMode::NONNEGATIVE_SIGNED), obj.info); }
};

class BlockTreeStoreError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

using BlockTreeBlockFn = std::function<void(const CDiskBlockIndex&)>;
using BlockTreeFileFn = std::function<void(const DiskBlockFileInfo&)>;

//! Store flags recorded in every commit record.
struct BlockTreeFlags {
    bool reindexing{false};
    bool pruned{false};

    friend bool operator==(const BlockTreeFlags&, const BlockTreeFlags&) = default;
};

inline constexpr size_t BLOCK_TREE_HEADER_SIZE{28};
inline constexpr size_t BLOCK_TREE_COMMIT_RECORD_SIZE{22};
inline constexpr size_t BLOCK_TREE_PUBLISH_MARKER_SIZE{8};

struct BlockTreeRecordsHeader {
    //! The random id of the file, which is also its publish marker.
    std::array<std::byte, BLOCK_TREE_PUBLISH_MARKER_SIZE> file_id{};
    uint64_t file_number{0};

    friend bool operator==(const BlockTreeRecordsHeader&, const BlockTreeRecordsHeader&) = default;
};

std::array<std::byte, BLOCK_TREE_HEADER_SIZE> EncodeBlockTreeRecordsHeader(const BlockTreeRecordsHeader& header);

struct BlockTreeHeaderError {
    enum class Kind {
        CORRUPT,
        UNSUPPORTED_VERSION,
    };

    Kind kind;
    std::string reason;
};

//! The header in `bytes`, or why it is invalid.
util::Expected<BlockTreeRecordsHeader, BlockTreeHeaderError> DecodeBlockTreeRecordsHeader(std::span<const std::byte, BLOCK_TREE_HEADER_SIZE> bytes);

//! What the commit record of a batch says.
struct BlockTreeBatchInfo {
    uint64_t generation{0};
    BlockTreeFlags flags;
    uint32_t records{0};
    //! The checksum of the batch.
    uint32_t batch_crc{0};
    //! The offset after its commit record.
    uint64_t end{0};
};

/**
 * Encodes a batch for the records file with `header`, starting at `offset`. Each call appends
 * complete encoded records to the caller's buffer, which may be flushed and cleared between calls.
 */
class BlockTreeBatchEncoder
{
public:
    BlockTreeBatchEncoder(const BlockTreeRecordsHeader& header, uint64_t offset);

    void Add(std::vector<std::byte>& out, const CDiskBlockIndex& block);
    void Add(std::vector<std::byte>& out, const DiskBlockFileInfo& file);
    BlockTreeBatchInfo Commit(std::vector<std::byte>& out, uint64_t generation, const BlockTreeFlags& flags);

private:
    const uint32_t m_seed;
    uint64_t m_offset;
    uint32_t m_batch_crc{0};
    uint32_t m_records{0};

    template <typename Value>
    void Append(std::vector<std::byte>& out, std::byte type, const Value& value);
};

//! Decode and verify the commit record in `bytes` at `offset` in the records file with `header`, or
//! return why it is invalid.
util::Expected<BlockTreeBatchInfo, std::string> DecodeBlockTreeCommitRecord(std::span<const std::byte, BLOCK_TREE_COMMIT_RECORD_SIZE> bytes, const BlockTreeRecordsHeader& header, uint64_t offset);

/**
 * Decodes and verifies the records of a records file one at a time, front to back, from the bytes
 * handed to Next() at Offset(): record and batch checksums, record counts, consecutive generations,
 * and that a commit record is followed by the publish marker.
 */
class BlockTreeRecordsDecoder
{
public:
    enum class Result {
        MORE,      //!< the record reaches over the end of the bytes given: more are to come
        FAULT,     //!< the record is invalid; Fault() says why
        BLOCK,     //!< a block record: Block()
        FILE,      //!< a file record: File()
        COMMIT,    //!< the commit record of a batch: CommittedBatch()
        PUBLISHED, //!< the publish marker of that batch
    };

    //! Check the batches of the records file with `header` from `offset` on, where the batch after
    //! the one of `generation` starts. By default, that is the first batch of the file.
    explicit BlockTreeRecordsDecoder(const BlockTreeRecordsHeader& header, uint64_t offset = BLOCK_TREE_HEADER_SIZE, uint64_t generation = 0);

    //! Check the record at the start of `bytes`, which lie at Offset(). Unless the result is MORE or
    //! FAULT, Offset() moves past it.
    Result Next(std::span<const std::byte> bytes);

    uint64_t Offset() const { return m_offset; }
    //! The last committed batch, once its commit record is checked.
    const std::optional<BlockTreeBatchInfo>& CommittedBatch() const { return m_committed_batch; }
    const CDiskBlockIndex& Block() const { return m_block; }
    const DiskBlockFileInfo& File() const { return m_file; }
    const std::string& Fault() const { return m_fault; }

private:
    const BlockTreeRecordsHeader m_header;
    const uint32_t m_seed;
    uint64_t m_offset;
    uint64_t m_generation;
    uint32_t m_batch_crc{0};
    uint32_t m_records{0};
    bool m_awaits_marker{false};
    std::optional<BlockTreeBatchInfo> m_committed_batch;
    CDiskBlockIndex m_block;
    DiskBlockFileInfo m_file;
    std::string m_fault;

    Result Fail(std::string reason);
    Result NextMarker(std::span<const std::byte> bytes);
    Result NextData(std::span<const std::byte> bytes);
    Result NextCommit(std::span<const std::byte> bytes);
};
} // namespace kernel

#endif // BITCOIN_KERNEL_BLOCKTREEFORMAT_H
