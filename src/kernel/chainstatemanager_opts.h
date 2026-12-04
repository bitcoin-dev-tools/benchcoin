// Copyright (c) 2022-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_CHAINSTATEMANAGER_OPTS_H
#define BITCOIN_KERNEL_CHAINSTATEMANAGER_OPTS_H

#include <kernel/notifications_interface.h>

#include <arith_uint256.h>
#include <dbwrapper.h>
#include <script/sigcache.h>
#include <txdb.h>
#include <uint256.h>
#include <util/byte_units.h>
#include <util/time.h>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <optional>

class CChainParams;
class ValidationSignals;

inline constexpr auto DEFAULT_MAX_TIP_AGE{24h};
//! The connect pool's threads when nothing derives them from the machine. bitcoind does: see
//! node::DefaultPrevoutFetchThreads().
inline constexpr int32_t DEFAULT_PREVOUTFETCH_THREADS{8};
inline constexpr size_t DEFAULT_BLOCK_CACHE_BYTES{128_MiB};

namespace kernel {
/** The block cache budget for a coins cache of `coins_cache_bytes`, where none is given (-blockcache, or
 *  btck_chainstate_manager_options_set_block_cache_bytes()): DEFAULT_BLOCK_CACHE_BYTES, but no more than the coins
 *  cache itself and at least 32 MiB. The blocks it holds are on disk, and a block not found in it is read back by
 *  the worker that validates it, so beside a small coins cache a large block cache holds memory the node was told
 *  not to use and gains nothing for it. */
inline size_t DefaultBlockCacheBytes(uint64_t coins_cache_bytes)
{
    return static_cast<size_t>(std::clamp<uint64_t>(coins_cache_bytes, 32_MiB, DEFAULT_BLOCK_CACHE_BYTES));
}

/**
 * An options struct for `ChainstateManager`, more ergonomically referred to as
 * `ChainstateManager::Options` due to the using-declaration in
 * `ChainstateManager`.
 */
struct ChainstateManagerOpts {
    const CChainParams& chainparams;
    fs::path datadir;
    std::optional<int32_t> check_block_index{};
    //! If set, it will override the minimum work we will assume exists on some valid chain.
    std::optional<arith_uint256> minimum_chain_work{};
    //! If set, it will override the block hash whose ancestors we will assume to have valid scripts without checking them.
    std::optional<uint256> assumed_valid_block{};
    //! If the tip is older than this, the node is considered to be in initial block download.
    std::chrono::seconds max_tip_age{DEFAULT_MAX_TIP_AGE};
    DBOptions coins_db{};
    CoinsViewOptions coins_view{};
    Notifications& notifications;
    ValidationSignals* signals{nullptr};
    //! Number of script check worker threads. Zero means no parallel verification.
    int worker_threads_num{0};
    //! Number of worker threads of the connect pool: they validate the blocks of the connect window during
    //! initial block download and share the reads of a block's inputs from the chainstate database. Zero
    //! means that the blocks of a connect window that was asked for are validated one after another, and
    //! that a block's inputs are read by the thread that validates it.
    int32_t prevoutfetch_threads_num{DEFAULT_PREVOUTFETCH_THREADS};
    //! Blocks validated at the same time during initial block download (-connectwindow). Zero means
    //! twice as many as the connect pool has workers; one disables the window.
    int connect_window{0};
    //! Budget of the connect-side block cache (node::BlockCache), on top of the database and coins caches.
    //! Zero disables it. bitcoind and the kernel library set it from their options, or else from their coins
    //! cache (DefaultBlockCacheBytes()).
    size_t block_cache_bytes{DEFAULT_BLOCK_CACHE_BYTES};
    //! Test only (-test=write_out_every_block): start a coins write-out run after every connected block,
    //! two blocks behind the tip, so that the database carries its head marker for the whole run.
    bool test_write_out_every_block{false};
    size_t script_execution_cache_bytes{DEFAULT_SCRIPT_EXECUTION_CACHE_BYTES};
    size_t signature_cache_bytes{DEFAULT_SIGNATURE_CACHE_BYTES};
};

} // namespace kernel

#endif // BITCOIN_KERNEL_CHAINSTATEMANAGER_OPTS_H
