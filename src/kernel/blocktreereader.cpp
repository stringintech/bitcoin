// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/blocktreereader.h>

#include <kernel/blocktreefiles.h>
#include <kernel/blocktreeformat.h>
#include <tinyformat.h>
#include <util/time.h>

#include <compare>
#include <string>
#include <utility>
#include <vector>

using namespace std::chrono_literals;

namespace kernel {
namespace {
//! How many looks a reader takes when the file it was about to read was removed.
constexpr int READER_ATTEMPTS{16};
//! How long a reader keeps looking while the file it is about to read is in use, and the pause
//! between two looks.
constexpr auto READER_IN_USE_TIMEOUT{1s};
constexpr auto READER_IN_USE_PAUSE{10ms};
} // namespace

BlockTreeReader::BlockTreeReader(fs::path dir, const BlockTreeBlockFn& block, const BlockTreeFileFn& file)
    : m_dir{std::move(dir)}
{
    if (RefreshView({}, block, file) == BlockTreeRefresh::Unchanged) {
        throw BlockTreeStoreError{strprintf("block tree store: no store is published in %s", fs::PathToString(m_dir))};
    }
}

BlockTreeReader::~BlockTreeReader() = default;

const BlockTreeFlags& BlockTreeReader::Flags() const
{
    return m_file->Loaded().flags;
}

BlockTreeRefresh BlockTreeReader::Refresh(const std::function<void()>& reloading, const BlockTreeBlockFn& block, const BlockTreeFileFn& file)
{
    if (m_failed) throw BlockTreeStoreError{"block tree store: this reader failed on an earlier refresh; take a new reader"};
    try {
        return RefreshView(reloading, block, file);
    } catch (...) {
        m_failed = true;
        throw;
    }
}

BlockTreeRefresh BlockTreeReader::RefreshView(const std::function<void()>& reloading, const BlockTreeBlockFn& block, const BlockTreeFileFn& file)
{
    const auto deadline{SteadyClock::now() + READER_IN_USE_TIMEOUT};
    // `attempt` counts files gone before they were opened; waiting for a file in use ends at
    // `deadline`.
    for (int attempt{0}; attempt < READER_ATTEMPTS;) {
        const auto numbers{ListRecordsFiles(m_dir)};
        if (numbers.empty()) return BlockTreeRefresh::Unchanged;

        // A file above the view: a rewrite or a new store, published as soon as it has its name.
        if (!m_file || numbers.front() > m_file->Header().file_number) {
            std::unique_ptr<BlockTreeRecordsReader> next;
            try {
                next = BlockTreeRecordsReader::Open(m_dir, numbers.front());
            } catch (const BlockTreeFileInUseError&) {
                if (SteadyClock::now() >= deadline) throw;
                UninterruptibleSleep(READER_IN_USE_PAUSE);
                continue;
            }
            // Removed between the listing and the open: look again.
            if (!next) {
                ++attempt;
                continue;
            }
            if (m_file && reloading) reloading();
            if (!next->LoadBatches(block, file)) throw CorruptError(numbers.front(), "it holds no publish marker");
            m_file = std::move(next);
            return BlockTreeRefresh::Reloaded;
        }

        return m_file->LoadBatches(block, file) ? BlockTreeRefresh::Appended : BlockTreeRefresh::Unchanged;
    }
    throw BlockTreeStoreError{"block tree store: records files kept changing while refreshing"};
}
} // namespace kernel
