// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_BLOCKTREEFILES_H
#define BITCOIN_KERNEL_BLOCKTREEFILES_H

#include <kernel/blocktreeformat.h>
#include <util/fs.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

//! Internal helpers to name, list and read the records files.

namespace kernel {
//! The name of the records file of this number: records.<number>.
std::string RecordsName(uint64_t number);
//! The temporary name of the records file of this number: records.<number>.tmp.
std::string TemporaryName(uint64_t number);

//! The numbers of the records files in `dir`, highest first.
std::vector<uint64_t> ListRecordsFiles(const fs::path& dir);
//! The numbers of the temporary records files in `dir`.
std::vector<uint64_t> ListTemporaryFiles(const fs::path& dir);

//! The error for the records file `number` that is corrupt, for the reason `why`.
BlockTreeStoreError CorruptError(uint64_t number, const std::string& why);

//! A records file cannot be opened for now: on Windows, while it is being renamed or removed.
class BlockTreeFileInUseError : public BlockTreeStoreError
{
public:
    using BlockTreeStoreError::BlockTreeStoreError;
};

/**
 * Reads one records file, and keeps track of how far it is loaded. Every read takes its bytes from
 * the file as it is then, so the file may change while it is open, and reads go on after it is
 * removed. All functions throw BlockTreeStoreError if the file cannot be read.
 */
class BlockTreeRecordsReader
{
public:
    //! What follows the last publish marker.
    struct Tail {
        //! The offset after the last whole batch, its publish marker not included if that is missing.
        uint64_t end{0};
        //! Whether that batch still needs its publish marker.
        bool needs_marker{false};
        //! Why the first invalid record there is invalid, with its offset; empty if there is none.
        //! What lies behind a batch that needs its marker is not checked.
        std::string fault;
    };

    //! The state of the store after the batches loaded so far.
    struct LoadedState {
        uint64_t generation{0};
        BlockTreeFlags flags;
        //! The offset after the last publish marker.
        uint64_t end{BLOCK_TREE_HEADER_SIZE};
    };

    //! Open the records file of this number in `dir` and verify its header. Returns nullptr if the
    //! file does not exist. Throws BlockTreeFileInUseError if the file is temporarily in use, or
    //! BlockTreeStoreError if it cannot be opened or its header is invalid.
    static std::unique_ptr<BlockTreeRecordsReader> Open(const fs::path& dir, uint64_t number);
    ~BlockTreeRecordsReader();

    const BlockTreeRecordsHeader& Header() const { return m_header; }
    uint64_t Size() const;

    //! Inspect what follows the last publish marker. Returns nullopt if nothing does. Throws
    //! BlockTreeStoreError if the file has no publish marker, or if the commit record before the tail
    //! is invalid.
    std::optional<Tail> InspectTail() const;

    /**
     * Hand over the records published since the last call, up to the last publish marker. Returns
     * whether a batch was published, which may hold no records.
     *
     * Each record is handed over once its own checksum is checked, before the rest of its batch is.
     * Throws BlockTreeStoreError if anything there is invalid: the caller must then drop what it
     * has.
     */
    bool LoadBatches(const BlockTreeBlockFn& on_block, const BlockTreeFileFn& on_file);
    const LoadedState& Loaded() const { return m_loaded; }

private:
    //! The open file, read with positional OS reads (blocktreefiles.cpp).
    class File;
    const std::unique_ptr<const File> m_file;
    BlockTreeRecordsHeader m_header;
    LoadedState m_loaded;

    BlockTreeRecordsReader(std::unique_ptr<File> file, uint64_t number);

    //! Search backwards from the offset `to` down to `from` for a publish marker that lies between
    //! them. Returns the offset after the last one, or nullopt if there is none. `from` is not below
    //! the end of the header, and `to` may lie past EOF.
    std::optional<uint64_t> FindLastMarker(uint64_t from, uint64_t to) const;

    //! Hand the records from decoder.Offset() up to the offset `to` to `decoder`, a chunk at a time,
    //! and call `on_record` after each valid one, until it returns false. Returns nullopt if it did,
    //! or if a record ends at `to`, and otherwise why the record at decoder.Offset() is invalid.
    std::optional<std::string> ReadRecords(BlockTreeRecordsDecoder& decoder, uint64_t to, const std::function<bool(BlockTreeRecordsDecoder::Result)>& on_record) const;
};
} // namespace kernel

#endif // BITCOIN_KERNEL_BLOCKTREEFILES_H
