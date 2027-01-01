// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>

#include <cstdint>
#include <optional>
#include <vector>

FUZZ_TARGET(chain)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    std::optional<CDiskBlockIndex> disk_block_index = ConsumeDeserializable<CDiskBlockIndex>(fuzzed_data_provider);
    if (!disk_block_index) {
        return;
    }

    // The entry the stored value is loaded into, as the node loads it.
    CBlockIndex index;
    index.nVersion = disk_block_index->nVersion;
    index.hashMerkleRoot = disk_block_index->hashMerkleRoot;
    index.nTime = disk_block_index->nTime;
    index.nBits = disk_block_index->nBits;
    index.nNonce = disk_block_index->nNonce;
    const uint256 zero{};
    index.phashBlock = &zero;
    {
        LOCK(::cs_main);
        index.nHeight = disk_block_index->nHeight;
        index.nStatus = disk_block_index->nStatus;
        index.nTx = disk_block_index->nTx;
        index.nFile = disk_block_index->nFile;
        index.nDataPos = disk_block_index->nDataPos;
        index.nUndoPos = disk_block_index->nUndoPos;
        (void)disk_block_index->ConstructBlockHash();
        (void)index.GetBlockPos();
        (void)index.GetBlockTime();
        (void)index.GetBlockTimeMax();
        (void)index.GetMedianTimePast();
        (void)index.GetUndoPos();
        (void)index.HaveNumChainTxs();
        (void)index.IsValid(BLOCK_VALID_TRANSACTIONS);
        (void)CDiskBlockIndex{&index};
    }

    const CBlockHeader block_header = index.GetBlockHeader();
    (void)index.BuildSkip();

    LIMITED_WHILE (fuzzed_data_provider.ConsumeBool(), 10000) {
        const BlockStatus block_status = fuzzed_data_provider.PickValueInArray({
            BlockStatus::BLOCK_VALID_UNKNOWN,
            BlockStatus::BLOCK_VALID_RESERVED,
            BlockStatus::BLOCK_VALID_TREE,
            BlockStatus::BLOCK_VALID_TRANSACTIONS,
            BlockStatus::BLOCK_VALID_CHAIN,
            BlockStatus::BLOCK_VALID_SCRIPTS,
            BlockStatus::BLOCK_VALID_MASK,
            BlockStatus::BLOCK_HAVE_DATA,
            BlockStatus::BLOCK_HAVE_UNDO,
            BlockStatus::BLOCK_HAVE_MASK,
            BlockStatus::BLOCK_FAILED_VALID,
            BlockStatus::BLOCK_OPT_WITNESS,
        });
        if (block_status & ~BLOCK_VALID_MASK) {
            continue;
        }
        WITH_LOCK(::cs_main, (void)index.RaiseValidity(block_status));
    }

    CBlockIndex block_index{block_header};
    block_index.phashBlock = &zero;
    (void)block_index.GetBlockHash();
    (void)block_index.ToString();
}
