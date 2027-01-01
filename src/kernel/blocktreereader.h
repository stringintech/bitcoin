// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_BLOCKTREEREADER_H
#define BITCOIN_KERNEL_BLOCKTREEREADER_H

#include <kernel/blocktreeformat.h>
#include <util/fs.h>

#include <functional>
#include <memory>

namespace kernel {
class BlockTreeRecordsReader;

enum class BlockTreeRefresh {
    Unchanged, //!< the view is the one before
    Appended,  //!< the records handed over are those written since the view before
    Reloaded,  //!< the records handed over are the whole store, in place of everything before
};

/**
 * A read-only view of the store, beside a writer that may be writing. The view is the highest
 * numbered records file, up to its last publish marker. A refresh hands over what was published
 * since in that file, or the whole of a higher file, which a rewrite or a wipe made, as a reload:
 * within a store, a view never goes back. Bytes after the last marker may be of a batch being
 * written, and are searched again at the next refresh; an invalid record before it is corruption,
 * which throws.
 *
 * The reader keeps the records file of its view open. One thread at a time per reader; any number
 * of readers may run concurrently beside a writer.
 */
class BlockTreeReader
{
public:
    //! Take a view of the store in the directory `dir`, and hand every record of it to the caller,
    //! as BlockTreeStore::Load() does. Throws BlockTreeStoreError if there is none to take, or on
    //! corruption: what was handed over before is then to be dropped.
    BlockTreeReader(fs::path dir, const BlockTreeBlockFn& block, const BlockTreeFileFn& file);
    ~BlockTreeReader();

    /**
     * Take the view that is published now, and hand the caller what it has beyond the view before.
     * `reloading` is called before the records of a reload: what was handed over before is to be
     * dropped. Records count only once the call returns: a batch is checked as a whole after its
     * records were handed over. Throws BlockTreeStoreError on corruption. After any throw, from here
     * or from a callback, records handed over are not taken back and the reader is done: every later
     * refresh throws. The caller drops what it has and takes a new reader.
     */
    BlockTreeRefresh Refresh(const std::function<void()>& reloading, const BlockTreeBlockFn& block, const BlockTreeFileFn& file);

    const BlockTreeFlags& Flags() const;

private:
    const fs::path m_dir;
    //! The records file of the view, loaded up to its last publish marker.
    std::unique_ptr<BlockTreeRecordsReader> m_file;
    //! A refresh threw: what was handed over may not match the view.
    bool m_failed{false};

    BlockTreeRefresh RefreshView(const std::function<void()>& reloading, const BlockTreeBlockFn& block, const BlockTreeFileFn& file);
};
} // namespace kernel

#endif // BITCOIN_KERNEL_BLOCKTREEREADER_H
