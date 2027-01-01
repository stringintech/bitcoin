// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_BLOCKTREESTORE_H
#define BITCOIN_KERNEL_BLOCKTREESTORE_H

#include <kernel/blocktreeformat.h>
#include <util/fs.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

class CDiskBlockIndex;

namespace kernel {
//! Writes one records file (blocktreestore.cpp).
class BlockTreeRecordsWriter;

struct BlockTreeStoreOptions {
    //! Replace any existing store with a new, empty store (with the reindexing flag set).
    bool wipe{false};
};

/**
 * The block tree store, opened to write: the block index entries (CDiskBlockIndex values), the
 * block file info (CBlockFileInfo values) and the reindexing and pruned flags of the node, in files
 * of its own. The record format is in kernel/blocktreeformat.h, the reader of the store in
 * kernel/blocktreereader.h.
 *
 *   records.<n>       the records, a batch at a time
 *   records.<n>.tmp   a records file being made, until its first batch is published
 *   writer.lock       held by the writer while the store is open
 *
 * The store is the highest numbered records file, up to its last committed batch. A records file is
 * made under its temporary name and renamed only once its first batch is published and synced, so
 * every records file holds at least one published batch.
 *
 * A batch is streamed to the file as it is filled (Batch). Once Write() returns, the batch survives
 * a power cut and readers see it; a power cut before that leaves it complete or absent. After a
 * failed write to its file, the store takes no further writes, and the next open decides what it
 * holds.
 *
 * Opening the store removes temporary files and expects at most two records files: the current store
 * and possibly one older file that a rewrite or wipe could not remove yet (such as when a reader
 * holds it open on Windows). More than two is an error. If there is none, or with `wipe`, the open
 * makes a new store, ready to write to. Otherwise the store is the highest file, and the first
 * Load() recovers its tail (completing a committed batch missing its publish marker, or truncating a
 * torn tail), reads every batch, and removes any older records file that can now be removed.
 *
 * The store is not thread-safe: callers serialize access. It holds the writer lock of the directory
 * while open, which keeps out a second writer, in this process or another.
 */
class BlockTreeStore
{
public:
    using Options = BlockTreeStoreOptions;

    /**
     * A batch being written, from Begin() or BeginRewrite() until Write(). Its records go to the
     * buffered file as they are added, so it holds little whatever its size. One batch is open at a
     * time, and it must not outlive its store. Dropped without Write(), a batch that wrote to the
     * store's file leaves the store failed; a rewrite's batch removes its temporary file, or the
     * next open does.
     */
    class Batch
    {
    public:
        Batch(Batch&& other) noexcept;
        Batch& operator=(Batch&&) = delete;
        ~Batch();

        void Add(const CDiskBlockIndex& block);
        void Add(const DiskBlockFileInfo& file);

    private:
        friend class BlockTreeStore;
        BlockTreeStore* m_store;
        //! The header of the records file the batch goes into.
        BlockTreeRecordsHeader m_header;
        BlockTreeBatchEncoder m_encoder;
        //! Scratch buffer for encoding one record before handing it to the buffered file.
        std::vector<std::byte> m_scratch;
        //! For a rewrite or a new store: the records file it makes, under its temporary name.
        std::unique_ptr<BlockTreeRecordsWriter> m_new_file;

        Batch(BlockTreeStore& store, const BlockTreeRecordsHeader& header, uint64_t offset, std::unique_ptr<BlockTreeRecordsWriter> new_file);
        //! Append the encoded record in m_scratch to the file and clear m_scratch.
        void WriteScratch();
    };

    /**
     * Open the store in the directory `dir`, which is created if it is not there, or make one if
     * there is none. Throws BlockTreeStoreError if another writer holds it, in this process or
     * another, or if it is not a store this can open; its records files are not changed then. With
     * `wipe`, the records files there, whatever they hold, give way to a new store and are removed.
     */
    BlockTreeStore(fs::path dir, const Options& options);
    ~BlockTreeStore();
    //! Whether the directory `dir` holds a records file.
    static bool Exists(const fs::path& dir);
    /**
     * Make a new store in `dir` (which must hold no records file yet) with a single atomic first
     * batch. `populate` adds the batch's records and returns the store's first flags; an empty
     * `populate` makes an empty store with default flags. The store becomes visible only once the
     * batch is committed and synced; if `populate` throws or a crash occurs beforehand, no store is
     * created. The caller then opens and loads the store normally.
     */
    static void Create(fs::path dir, const std::function<BlockTreeFlags(Batch&)>& populate);

    /**
     * Recover and read the opened store, handing every record to the caller in the order written.
     * The store takes writes only after Load() succeeds; once it has returned, or if the open made
     * a new store, a call hands over nothing. Records count only once the call returns, as each
     * batch is verified as a whole after its records are handed over. Throws BlockTreeStoreError on
     * corruption or read failure: anything handed over before the throw must be dropped. A throw
     * from a callback stops the read there, with the end of the file repaired and the store still
     * not loaded.
     */
    void Load(const BlockTreeBlockFn& block, const BlockTreeFileFn& file);

    //! Throws BlockTreeStoreError before the store is loaded.
    const BlockTreeFlags& Flags() const;

    Batch Begin();
    /**
     * A batch for the next records file, to hold every block and every block file. Written, it
     * becomes the store, and the file before is removed; an old file that cannot be removed is left,
     * and tried again by the next rewrite or open. Nullopt while a file an earlier rewrite left
     * cannot be removed yet.
     */
    std::optional<Batch> BeginRewrite();
    void Write(Batch batch);
    //! Change a flag, as a batch without records. Nothing is written if it is set as asked. Throws
    //! BlockTreeStoreError before the store is loaded.
    void WriteReindexing(bool reindexing);
    void WritePruned(bool pruned);

private:
    //! Creates the directory of the store if it is not there, and holds its writer lock for as
    //! long as it lives.
    class DirectoryLock
    {
    public:
        explicit DirectoryLock(fs::path dir);
        ~DirectoryLock();
        DirectoryLock(const DirectoryLock&) = delete;
        DirectoryLock& operator=(const DirectoryLock&) = delete;

    private:
        const fs::path m_dir;
        //! The canonical directory: its key among the stores this process has open to write.
        std::string m_key;
        std::unique_ptr<fsbridge::FileLock> m_file_lock;
    };

    struct CreateTag {};
    BlockTreeStore(CreateTag, fs::path dir, const std::function<BlockTreeFlags(Batch&)>& populate);

    const fs::path m_dir;
    //! Declared before m_writer, so the records file is closed before the lock is released.
    const DirectoryLock m_lock;
    //! Load() read the store, or the open made it empty.
    bool m_loaded{false};
    bool m_batch_open{false};
    //! A write began and did not finish: the store takes no further write.
    bool m_failed{false};
    //! The header of the records file of the store.
    BlockTreeRecordsHeader m_header;
    uint64_t m_generation{0};
    BlockTreeFlags m_flags;
    //! Where the next batch goes.
    uint64_t m_end{0};
    std::unique_ptr<BlockTreeRecordsWriter> m_writer;

    void RemoveTemporaryFiles() const;
    void CheckWritable() const;
    //! A batch for the records file `number`, made under its temporary name.
    Batch BeginNewFile(uint64_t number);
    //! Make a new store in the records file `number`, with no records: it counts as loaded.
    void CreateEmpty(uint64_t number, const BlockTreeFlags& flags);
    //! Remove the records file `number`, or throw if it cannot be removed now.
    void RemoveNow(uint64_t number) const;
    void Commit(Batch batch, const BlockTreeFlags& flags);
    //! Publish the first batch of a new records file, rename it, and make it the store. The others
    //! are removed, or left.
    void CommitNewFile(Batch& batch, const BlockTreeBatchInfo& info);
    //! Remove every records file but the one of the store. Returns whether no other is left.
    bool RemoveOthers();
};

} // namespace kernel

#endif // BITCOIN_KERNEL_BLOCKTREESTORE_H
