// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_UTIL_VALIDATION_H
#define BITCOIN_TEST_UTIL_VALIDATION_H

#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <util/task_runner.h>
#include <validation.h>

#include <cstddef>
#include <functional>
#include <thread>
#include <utility>
#include <vector>

namespace node {
class BlockManager;
struct NodeContext;
}
class BaseIndex;
class CValidationInterface;
class FakeNodeClock;
struct TestingSetup;

/// Runs callbacks synchronously and deterministically, while avoiding DEBUG_LOCKORDER false positives.
class ImmediateBackgroundTaskRunner : public util::TaskRunnerInterface
{
public:
    void insert(std::function<void()> func) override { std::thread(std::move(func)).join(); }
    void flush() override {}
    size_t size() override { return 0; }
};

struct TestBlockManager : public node::BlockManager {
    using node::BlockManager::BlockManager;
    /** Test-only method to clear internal state for fuzzing */
    void CleanupForFuzzing();
    /** Have the next block index write include `index` */
    void MarkDirty(CBlockIndex* index) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { m_dirty_blockindex.insert(index); }
    /** Whether block file `file`, or its undo file, was written to since its last sync */
    bool BlockFileUnsynced(int file) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { return m_unsynced_block_files.contains(file); }
    bool UndoFileUnsynced(int file) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { return m_unsynced_undo_files.contains(file); }
    /** Where the next undo data of block file `file` is claimed */
    void SetUndoSize(int file, uint64_t size) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { m_blockfile_info.at(file).nUndoSize = size; }
    using node::BlockManager::LeaveCursorFile;
    using node::BlockManager::MaxBlockfileNum;
};

struct TestChainstateManager : public ChainstateManager {
    /** Disable the next write of all chainstates */
    void DisableNextWrite();
    /** Reset the ibd cache to its initial state */
    void ResetIbd();
    /** Toggle IsInitialBlockDownload from true to false */
    void JumpOutOfIbd();
    /** Wrappers that avoid making chainstatemanager internals public for tests */
    void InvalidBlockFound(CBlockIndex* pindex, const BlockValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    void InvalidChainFound(CBlockIndex* pindexNew) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    CBlockIndex* FindMostWorkChain() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    void ResetBestInvalid() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
};

class ValidationInterfaceTest
{
public:
    static void BlockConnected(
        const kernel::ChainstateRole& role,
        CValidationInterface& obj,
        const std::shared_ptr<const CBlock>& block,
        const CBlockIndex* pindex);
};

struct ResetOptions {
    bool init_block_filter_basic{false};
};

std::vector<std::pair<COutPoint, CAmount>> ResetChainmanAndMempool(TestingSetup& setup, FakeNodeClock& node_clock, const ResetOptions& opts = {});

/// Drain validation callbacks before stopping an index, matching Shutdown() in init.cpp.
void StopIndex(BaseIndex& index, node::NodeContext& node);

#endif // BITCOIN_TEST_UTIL_VALIDATION_H
