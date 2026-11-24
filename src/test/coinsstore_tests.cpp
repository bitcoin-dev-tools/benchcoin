// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coins.h>
#include <coinsstore.h>
#include <dbwrapper.h>
#include <kernel/coinstats.h>
#include <memusage.h>
#include <node/blockstorage.h>
#include <primitives/block.h>
#include <script/script.h>
#include <test/util/coinsstore.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <txdb.h>
#include <undo.h>
#include <util/string.h>
#include <util/threadpool.h>
#include <util/byte_units.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <atomic>
#include <future>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>


//! A started pool for a flush's further workers, as the node gives the store its connect pool.
static std::shared_ptr<ThreadPool> FlushHelpers()
{
    auto pool{std::make_shared<ThreadPool>("flush")};
    pool->Start(3);
    return pool;
}

void UpdateCoins(const CTransaction& tx, CCoinsViewCache& inputs, CTxUndo& txundo, int nHeight);

BOOST_FIXTURE_TEST_SUITE(coinsstore_tests, BasicTestingSetup)

namespace {

COutPoint RandomOutpoint(FastRandomContext& rng, uint32_t txids)
{
    // A small txid space so that the same outpoints are revisited, spread over the first byte, which picks the
    // shard (ShardIndex()).
    uint256 h;
    h.data()[0] = static_cast<unsigned char>(rng.randrange(txids) * 256 / txids);
    return COutPoint{Txid::FromUint256(h), static_cast<uint32_t>(rng.randrange(3))};
}

Coin RandomCoin(FastRandomContext& rng, int height)
{
    CTxOut out{static_cast<CAmount>(rng.randrange(1000) + 1), CScript() << std::vector<unsigned char>(rng.randbytes(4))};
    return Coin{std::move(out), height, /*fCoinBaseIn=*/false};
}

//! The visible state of a view over a universe of outpoints.
std::map<COutPoint, std::optional<Coin>> Visible(const CCoinsView& view, const std::vector<COutPoint>& universe)
{
    std::map<COutPoint, std::optional<Coin>> out;
    for (const COutPoint& op : universe) out[op] = view.PeekCoin(op);
    return out;
}

bool Same(const std::optional<Coin>& a, const std::optional<Coin>& b)
{
    if (!a && !b) return true;
    if (!a || !b) return false;
    return a->out == b->out && a->nHeight == b->nHeight && a->fCoinBase == b->fCoinBase;
}

void CheckSameVisible(const CCoinsView& a, const CCoinsView& b, const std::vector<COutPoint>& universe)
{
    const auto va{Visible(a, universe)};
    const auto vb{Visible(b, universe)};
    for (const COutPoint& op : universe) {
        BOOST_CHECK_MESSAGE(Same(va.at(op), vb.at(op)), "mismatch at " << op.ToString());
    }
}

std::vector<COutPoint> Universe(uint32_t txids)
{
    std::vector<COutPoint> out;
    for (uint32_t t{0}; t < txids; ++t) {
        uint256 h;
        h.data()[0] = static_cast<unsigned char>(t * 256 / txids);
        for (uint32_t n{0}; n < 3; ++n) out.emplace_back(Txid::FromUint256(h), n);
    }
    return out;
}

//! A block creates `outpoint`: the one confirmed change. Returns the number of conflicts.
uint32_t Create(CoinsStore& store, const COutPoint& outpoint, Coin coin, bool possible_overwrite)
{
    std::vector<OwnedChange> changes;
    changes.push_back({.outpoint = outpoint, .coin = std::move(coin), .possible_overwrite = possible_overwrite});
    return ApplyConfirmed(store, changes);
}

//! A block spends `outpoint`, whichever coin is there. Returns the number of conflicts.
uint32_t Spend(CoinsStore& store, const COutPoint& outpoint)
{
    std::vector<OwnedChange> changes;
    changes.push_back({.outpoint = outpoint, .coin = Coin{}});
    return ApplyConfirmed(store, changes);
}

//! A write-out run as the node makes one: begun, streamed to the base and committed.
std::unique_ptr<CoinsStore::WriteOutRun> WriteOut(CoinsStore& store, const uint256& new_head)
{
    auto run{store.BeginWriteOut(new_head)};
    BOOST_REQUIRE(run);
    store.StreamWriteOut(*run);
    store.CommitWriteOut(*run);
    return run;
}

//! A base that keeps the changes of the latest run written through it.
class RunBase final : public CCoinsViewBacked
{
public:
    using CCoinsViewBacked::CCoinsViewBacked;
    std::vector<CoinWrite> m_writes;
    void WriteRun(const std::vector<CoinWrite>& writes, const uint256& new_head, const uint256& old_head, bool final) override
    {
        // A run ends with a write of no changes, which closes or moves its marker.
        if (std::exchange(m_closed, writes.empty())) m_writes.clear();
        m_writes.insert(m_writes.end(), writes.begin(), writes.end());
        CCoinsViewBacked::WriteRun(writes, new_head, old_head, final);
    }

private:
    bool m_closed{false};
};

} // namespace

//! The store, driven as a cache would be (adds, spends, child flushes, full flushes), shows the same coins
//! as a CCoinsViewCache over an identical database at every step, and after a run its database holds
//! what the cache's does.
BOOST_AUTO_TEST_CASE(same_as_cache_under_random_operations)
{
    constexpr uint32_t TXIDS{24};
    const auto universe{Universe(TXIDS)};
    CCoinsViewDB db_cache{MemoryDb("cache"), {}};
    CCoinsViewDB db_store{MemoryDb("store"), {}};
    CCoinsViewCache cache{&db_cache};
    RunBase base{&db_store};
    CoinsStore store{&base, /*shards=*/8, /*deterministic=*/true};
    std::set<size_t> shards;
    for (const COutPoint& op : universe) shards.insert(store.ShardIndex(op));
    BOOST_REQUIRE_EQUAL(shards.size(), store.ShardCount());
    const uint256 genesis{m_rng.rand256()};
    cache.SetBestBlock(genesis);
    store.SetBestBlock(genesis);

    for (int step{1}; step < 400; ++step) {
        const uint256 block_hash{m_rng.rand256()};
        // Some operations straight on the tier, some through a child cache as a block connection does.
        if (m_rng.randbool()) {
            for (int i{0}; i < 6; ++i) {
                const COutPoint op{RandomOutpoint(m_rng, TXIDS)};
                if (m_rng.randrange(3) == 0) {
                    // SpendCoin() answers true for any entry it holds, spent or not, in both; the store keeps
                    // a spent entry until a run has written its erase, so only the answer for a visible coin is comparable.
                    const bool had{cache.HaveCoin(op)};
                    BOOST_CHECK_EQUAL(had, store.HaveCoin(op));
                    const bool a{cache.SpendCoin(op)};
                    const bool b{store.SpendCoin(op)};
                    if (had) BOOST_CHECK(a && b);
                } else {
                    Coin coin{RandomCoin(m_rng, step)};
                    Coin copy{coin};
                    const bool overwrite{cache.HaveCoin(op)};
                    BOOST_CHECK_EQUAL(overwrite, store.HaveCoin(op));
                    cache.AddCoin(op, std::move(coin), overwrite);
                    store.AddCoin(op, std::move(copy), overwrite);
                }
            }
            cache.SetBestBlock(block_hash);
            store.SetBestBlock(block_hash);
        } else {
            CCoinsViewCache child_cache{&cache};
            CCoinsViewCache child_store{&store};
            for (int i{0}; i < 6; ++i) {
                const COutPoint op{RandomOutpoint(m_rng, TXIDS)};
                if (m_rng.randrange(3) == 0) {
                    const bool had{child_cache.HaveCoin(op)};
                    BOOST_CHECK_EQUAL(had, child_store.HaveCoin(op));
                    const bool a{child_cache.SpendCoin(op)};
                    const bool b{child_store.SpendCoin(op)};
                    if (had) BOOST_CHECK(a && b);
                } else {
                    Coin coin{RandomCoin(m_rng, step)};
                    Coin copy{coin};
                    const bool overwrite{child_cache.HaveCoin(op)};
                    BOOST_CHECK_EQUAL(overwrite, child_store.HaveCoin(op));
                    child_cache.AddCoin(op, std::move(coin), overwrite);
                    child_store.AddCoin(op, std::move(copy), overwrite);
                }
            }
            child_cache.SetBestBlock(block_hash);
            child_store.SetBestBlock(block_hash);
            child_cache.Flush();
            child_store.Flush();
        }
        CheckSameVisible(cache, store, universe);
        BOOST_CHECK(cache.GetBestBlock() == store.GetBestBlock());

        // Now and then write out, the store either synchronously or as a run: afterwards the databases
        // must agree and the views must still agree on everything.
        if (step % 25 == 0) {
            cache.Sync();
            if (m_rng.randbool()) {
                store.Sync();
            } else {
                auto run{store.BeginWriteOut(block_hash)};
                store.StreamWriteOut(*run);
                store.CommitWriteOut(*run);
                BOOST_CHECK(store.WrittenHead() == block_hash);
                BOOST_CHECK_EQUAL(store.GetDirtyCount(), 0U);
            }
            CheckSameVisible(db_cache, db_store, universe);
            BOOST_CHECK(db_store.GetBestBlock() == block_hash);
            BOOST_CHECK(db_store.GetHeadBlocks().empty());
            CheckSameVisible(cache, store, universe);
            store.SanityCheck();
        }
    }
    // A final drain leaves both databases identical and consistent.
    cache.Flush();
    store.Flush();
    CheckSameVisible(db_cache, db_store, universe);
    BOOST_CHECK(db_store.GetHeadBlocks().empty());
    BOOST_CHECK_EQUAL(store.GetCacheSize(), 0U);
}

//! A coin created and spent between two runs is never written, not even as an erase, and a spent entry
//! that was written is erased on the next run.
BOOST_AUTO_TEST_CASE(fresh_coins_leave_no_trace)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    RunBase base{&db};
    CoinsStore store{&base, 4, true};
    store.SetBestBlock(uint256::ONE);
    const COutPoint a{Txid::FromUint256(uint256{10}), 0};
    const COutPoint b{Txid::FromUint256(uint256{11}), 0};
    store.AddCoin(a, RandomCoin(m_rng, 1), false);
    store.AddCoin(b, RandomCoin(m_rng, 1), false);
    BOOST_CHECK(store.SpendCoin(a)); // fresh: dropped outright
    BOOST_CHECK_EQUAL(store.GetCacheSize(), 1U);
    WriteOut(store, uint256{2});
    BOOST_REQUIRE_EQUAL(base.m_writes.size(), 1U); // only b
    BOOST_CHECK(base.m_writes[0].coin.has_value());
    BOOST_CHECK(db.PeekCoin(b).has_value());
    BOOST_CHECK_EQUAL(store.GetDirtyCount(), 0U);
    // b is in the database now; spending it must produce an erase even though it was fresh once.
    BOOST_CHECK(store.SpendCoin(b));
    BOOST_CHECK_EQUAL(store.GetDirtyCount(), 1U);
    WriteOut(store, uint256{3});
    BOOST_REQUIRE_EQUAL(base.m_writes.size(), 1U);
    BOOST_CHECK(!base.m_writes[0].coin.has_value());
    BOOST_CHECK(!db.PeekCoin(b).has_value());
    BOOST_CHECK_EQUAL(store.GetCacheSize(), 0U);
}

//! A base whose n-th write fails, counted from one; no write fails while n is zero.
class FailingAtBase final : public CCoinsViewBacked
{
public:
    using CCoinsViewBacked::CCoinsViewBacked;
    int m_calls{0};
    int m_fail_at{0};
    void WriteRun(const std::vector<CoinWrite>& writes, const uint256& new_head, const uint256& old_head, bool final) override
    {
        if (++m_calls == m_fail_at) throw std::runtime_error{"the write failed"};
        CCoinsViewBacked::WriteRun(writes, new_head, old_head, final);
    }
};

//! A run whose write fails is abandoned and is no longer in flight. What it collected counts as written in
//! the tier and is not in the database, so the tier refuses every write after it.
BOOST_AUTO_TEST_CASE(failed_run_ends_all_writes)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    FailingAtBase base{&db};
    CoinsStore store{&base, 256, true};
    store.SetBestBlock(uint256::ONE);
    const COutPoint outpoint{Txid::FromUint256(m_rng.rand256()), 0};
    store.AddCoin(outpoint, RandomCoin(m_rng, 1), false);
    BOOST_CHECK(!store.FlushFailed());
    base.m_fail_at = 1;
    BOOST_CHECK_THROW(store.Sync(), std::runtime_error);
    BOOST_CHECK(!store.RunInFlight());
    BOOST_CHECK(store.FlushFailed());
    BOOST_CHECK_THROW(store.Flush(), std::runtime_error);
    BOOST_CHECK(!db.PeekCoin(outpoint));
    // A forced sync refuses as well: it would close the marker over what the failed run had collected.
    BOOST_CHECK_THROW(store.Sync(), std::runtime_error);
    BOOST_CHECK(!db.PeekCoin(outpoint));
    // And so does a run started directly.
    BOOST_CHECK_THROW(store.BeginWriteOut(uint256::ONE), std::runtime_error);
    BOOST_CHECK(!store.RunInFlight());
}

//! Counts what is written through it: the runs, their changes, and what they come to as database batches.
class CountingBase final : public CCoinsViewBacked
{
public:
    using CCoinsViewBacked::CCoinsViewBacked;
    Mutex m_mutex;
    size_t m_runs GUARDED_BY(m_mutex){0};
    size_t m_changes GUARDED_BY(m_mutex){0};
    uint64_t m_bytes GUARDED_BY(m_mutex){0};
    void WriteRun(const std::vector<CoinWrite>& writes, const uint256& new_head, const uint256& old_head, bool final) override EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        {
            LOCK(m_mutex);
            ++m_runs;
            m_changes += writes.size();
            for (const CoinWrite& write : writes) m_bytes += write.coin ? 45 + write.coin->out.scriptPubKey.size() : 38;
        }
        CCoinsViewBacked::WriteRun(writes, new_head, old_head, final);
    }
};

//! A flush whose helpers' pool is busy with tasks that wait writes every range itself and returns; the helper
//! tasks that come up later find their ranges taken and return at once.
BOOST_AUTO_TEST_CASE(flush_with_a_busy_pool_writes_every_range_itself)
{
    if (std::thread::hardware_concurrency() < 2) return; // one core: the flush has one worker and no helpers
    static constexpr uint64_t BATCH{4000};
    CCoinsViewDB db{MemoryDb("store"), {}};
    CountingBase base{&db};
    auto pool{FlushHelpers()};
    std::promise<void> release;
    const std::shared_future<void> released{release.get_future().share()};
    std::atomic<int> waiting{0};
    for (size_t i{0}; i < pool->WorkersCount(); ++i) {
        BOOST_REQUIRE(pool->Submit([&waiting, released] { ++waiting; released.wait(); }));
    }
    while (waiting.load() < static_cast<int>(pool->WorkersCount())) std::this_thread::yield();
    {
        CoinsStore store{&base, 256, true};
        store.SetBaseWrites(BATCH, /*concurrent=*/true);
        store.SetFlushHelpers(pool);
        store.SetBestBlock(uint256::ONE);
        std::map<COutPoint, Coin> expected;
        for (int i{0}; i < 2000; ++i) {
            const COutPoint outpoint{Txid::FromUint256(m_rng.rand256()), 0};
            Coin coin{RandomCoin(m_rng, 1)};
            expected.emplace(outpoint, coin);
            store.AddCoin(outpoint, std::move(coin), false);
        }
        store.Flush();
        BOOST_CHECK_EQUAL(store.GetCacheSize(), 0U);
        BOOST_CHECK(db.GetBestBlock() == uint256::ONE);
        for (const auto& [outpoint, coin] : expected) {
            const std::optional<Coin> found{db.PeekCoin(outpoint)};
            BOOST_REQUIRE(found);
            BOOST_CHECK(found->out == coin.out);
        }
        release.set_value();
        // The helper tasks queued behind the waiting ones run and return before the store goes.
        pool->Stop();
    }
}

//! As above, with the helper tasks still queued when the store is gone: they come up after it was destroyed, find
//! their ranges taken and return, touching nothing of the store or of the flush, whose state went with them.
BOOST_AUTO_TEST_CASE(flush_helpers_coming_up_after_the_store_return_at_once)
{
    if (std::thread::hardware_concurrency() < 2) return; // one core: the flush has one worker and no helpers
    static constexpr uint64_t BATCH{4000};
    CCoinsViewDB db{MemoryDb("store"), {}};
    CountingBase base{&db};
    auto pool{FlushHelpers()};
    std::promise<void> release;
    const std::shared_future<void> released{release.get_future().share()};
    std::atomic<int> waiting{0};
    for (size_t i{0}; i < pool->WorkersCount(); ++i) {
        BOOST_REQUIRE(pool->Submit([&waiting, released] { ++waiting; released.wait(); }));
    }
    while (waiting.load() < static_cast<int>(pool->WorkersCount())) std::this_thread::yield();
    {
        CoinsStore store{&base, 256, true};
        store.SetBaseWrites(BATCH, /*concurrent=*/true);
        store.SetFlushHelpers(pool);
        store.SetBestBlock(uint256::ONE);
        for (int i{0}; i < 2000; ++i) store.AddCoin(COutPoint{Txid::FromUint256(m_rng.rand256()), 0}, RandomCoin(m_rng, 1), false);
        store.Flush();
        BOOST_CHECK_EQUAL(store.GetCacheSize(), 0U);
        BOOST_CHECK(db.GetBestBlock() == uint256::ONE);
        // The flush handed ranges to the pool, whose workers all wait: its tasks are queued still.
        BOOST_REQUIRE_GT(pool->WorkQueueSize(), 0U);
    }
    // The store is gone; the queued helper tasks run now.
    release.set_value();
    pool->Stop();
    BOOST_CHECK_EQUAL(pool->WorkQueueSize(), 0U);
    BOOST_CHECK(db.GetBestBlock() == uint256::ONE);
}

//! A flush fills its batches across the shards up to the batch size, a batch not being a shard's worth of
//! changes, with several workers writing; the database then holds every change and the tier is empty.
BOOST_AUTO_TEST_CASE(flush_fills_batches_across_shards)
{
    static constexpr uint64_t BATCH{4000};
    CCoinsViewDB db{MemoryDb("store"), {}};
    CountingBase base{&db};
    CoinsStore store{&base, 256, true};
    store.SetBaseWrites(BATCH, /*concurrent=*/true);
    store.SetFlushHelpers(FlushHelpers());
    store.SetBestBlock(uint256::ONE);
    std::map<COutPoint, std::optional<Coin>> expected;
    std::vector<COutPoint> first;
    for (int i{0}; i < 2000; ++i) {
        const COutPoint outpoint{Txid::FromUint256(m_rng.rand256()), 0};
        Coin coin{RandomCoin(m_rng, 1)};
        expected[outpoint] = coin;
        first.push_back(outpoint);
        store.AddCoin(outpoint, std::move(coin), false);
    }
    store.Sync(); // in the database, so that spending them owes an erase
    store.SetBestBlock(uint256{2});
    for (size_t i{0}; i < first.size(); i += 4) {
        BOOST_REQUIRE(store.SpendCoin(first[i]));
        expected[first[i]] = std::nullopt;
    }
    for (int i{0}; i < 2000; ++i) {
        const COutPoint outpoint{Txid::FromUint256(m_rng.rand256()), 0};
        Coin coin{RandomCoin(m_rng, 2)};
        expected[outpoint] = coin;
        store.AddCoin(outpoint, std::move(coin), false);
    }
    WITH_LOCK(base.m_mutex, base.m_runs = 0; base.m_changes = 0; base.m_bytes = 0);
    store.Flush();
    BOOST_CHECK_EQUAL(store.GetCacheSize(), 0U);
    BOOST_CHECK(db.GetBestBlock() == uint256{2});
    BOOST_CHECK(db.GetHeadBlocks().empty());
    for (const auto& [outpoint, coin] : expected) {
        BOOST_CHECK_MESSAGE(Same(db.PeekCoin(outpoint), coin), "mismatch at " << outpoint.ToString());
    }
    {
        LOCK(base.m_mutex);
        BOOST_CHECK_EQUAL(base.m_changes, 2500U);
        // Batches of whole shards, each within a shard's changes of the batch size, then what each worker
        // had left, and the run that closes the marker: far fewer and far larger than a run for each of the
        // 256 shards would be.
        BOOST_CHECK_GE(base.m_runs, base.m_bytes / (BATCH + 100));
        BOOST_CHECK_LE(base.m_runs, base.m_bytes / (BATCH - 1000) + 5);
    }
    // Not under the base's lock: the flush workers take it under a shard's mutex, which this takes.
    store.SanityCheck();
}

//! Records the range of txids of every run written through it, in the order the database has its keys in.
class RangeBase final : public CCoinsViewBacked
{
public:
    using CCoinsViewBacked::CCoinsViewBacked;
    Mutex m_mutex;
    std::vector<std::pair<uint256, uint256>> m_ranges GUARDED_BY(m_mutex);
    //! Runs whose changes were not in the descending order of the keys.
    size_t m_unordered GUARDED_BY(m_mutex){0};
    void WriteRun(const std::vector<CoinWrite>& writes, const uint256& new_head, const uint256& old_head, bool final) override EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        if (!writes.empty()) {
            const auto [lo, hi]{std::ranges::minmax_element(writes, {}, [](const CoinWrite& write) { return write.outpoint.hash.ToUint256(); })};
            const bool ordered{std::ranges::is_sorted(writes, [](const CoinWrite& a, const CoinWrite& b) { return b.outpoint < a.outpoint; })};
            LOCK(m_mutex);
            m_ranges.emplace_back(lo->outpoint.hash.ToUint256(), hi->outpoint.hash.ToUint256());
            if (!ordered) ++m_unordered;
        }
        CCoinsViewBacked::WriteRun(writes, new_head, old_head, final);
    }
};

//! A flush of shards that are small against a batch writes batches of whole neighbouring shards: ranges
//! of the database's keys that do not reach into one another, from several workers.
BOOST_AUTO_TEST_CASE(flush_batches_are_disjoint_key_ranges)
{
    static constexpr uint64_t BATCH{20000};
    CCoinsViewDB db{MemoryDb("store"), {}};
    RangeBase base{&db};
    CoinsStore store{&base, 64};
    store.SetBaseWrites(BATCH, /*concurrent=*/true);
    store.SetFlushHelpers(FlushHelpers());
    store.SetBestBlock(uint256::ONE);
    std::map<COutPoint, Coin> expected;
    for (int i{0}; i < 4000; ++i) {
        const COutPoint outpoint{Txid::FromUint256(m_rng.rand256()), uint32_t(i % 3)};
        Coin coin{RandomCoin(m_rng, 1)};
        expected[outpoint] = coin;
        store.AddCoin(outpoint, std::move(coin), false);
    }
    store.Flush();
    BOOST_CHECK_EQUAL(store.GetCacheSize(), 0U);
    BOOST_CHECK(db.GetBestBlock() == uint256::ONE);
    BOOST_CHECK(db.GetHeadBlocks().empty());
    for (const auto& [outpoint, coin] : expected) {
        BOOST_CHECK_MESSAGE(Same(db.PeekCoin(outpoint), coin), "mismatch at " << outpoint.ToString());
    }
    LOCK(base.m_mutex);
    // A shard's share is a fifth of a batch or so: a batch is a few shards, and there are many batches.
    BOOST_CHECK_GE(base.m_ranges.size(), 8U);
    BOOST_CHECK_LE(base.m_ranges.size(), 64U);
    std::ranges::sort(base.m_ranges);
    for (size_t i{1}; i < base.m_ranges.size(); ++i) {
        BOOST_CHECK_MESSAGE(base.m_ranges[i - 1].second < base.m_ranges[i].first, "batches " << i - 1 << " and " << i << " overlap");
    }
}

//! A shard larger than a batch is written as one run in the order of its keys, the outputs of one
//! transaction among themselves included, and never as two runs that both cover its range: the database
//! cuts the run at its batch size, and holds every change.
BOOST_AUTO_TEST_CASE(flush_never_ends_a_batch_inside_a_shard)
{
    static constexpr uint64_t BATCH{4000};
    CCoinsViewDB db{MemoryDb("store"), {.batch_write_bytes = BATCH, .simulate_crash_ratio = 0}};
    RangeBase base{&db};
    CoinsStore store{&base, 4};
    store.SetBaseWrites(BATCH, /*concurrent=*/true);
    store.SetFlushHelpers(FlushHelpers());
    store.SetBestBlock(uint256::ONE);
    std::map<COutPoint, Coin> expected;
    for (int i{0}; i < 500; ++i) {
        const Txid txid{Txid::FromUint256(m_rng.rand256())};
        for (uint32_t n{0}; n < 4; ++n) {
            Coin coin{RandomCoin(m_rng, 1)};
            expected[COutPoint{txid, n}] = coin;
            store.AddCoin(COutPoint{txid, n}, std::move(coin), false);
        }
    }
    store.Flush();
    BOOST_CHECK_EQUAL(store.GetCacheSize(), 0U);
    BOOST_CHECK(db.GetBestBlock() == uint256::ONE);
    BOOST_CHECK(db.GetHeadBlocks().empty());
    for (const auto& [outpoint, coin] : expected) {
        BOOST_CHECK_MESSAGE(Same(db.PeekCoin(outpoint), coin), "mismatch at " << outpoint.ToString());
    }
    LOCK(base.m_mutex);
    // A shard's share is six batches or so, and it is one run.
    BOOST_CHECK_EQUAL(base.m_ranges.size(), 4U);
    BOOST_CHECK_EQUAL(base.m_unordered, 0U);
    std::ranges::sort(base.m_ranges);
    for (size_t i{1}; i < base.m_ranges.size(); ++i) {
        BOOST_CHECK_MESSAGE(base.m_ranges[i - 1].second < base.m_ranges[i].first, "batches " << i - 1 << " and " << i << " overlap");
    }
}

//! A streamed run whose chunk holds one change, so that every change is a chunk of its own and a chunk ends
//! inside each shard that holds entries, leaves the database, the heads and the tier as a run of one chunk leaves
//! them, once it is committed. The database at a chunk boundary is not looked at.
BOOST_AUTO_TEST_CASE(streamed_run_in_chunks_of_one_change)
{
    const auto hash{[](int height) { return uint256{static_cast<uint8_t>(height)}; }};
    static constexpr int HEIGHTS{6};
    static constexpr int PER_HEIGHT{8};
    const auto outpoint{[](int height, int n) { return COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(height * 16 + n)}), 0}; }};
    std::vector<Coin> coins;
    for (int height{1}; height <= HEIGHTS; ++height) {
        for (int n{0}; n < PER_HEIGHT; ++n) coins.push_back(RandomCoin(m_rng, height));
    }
    const auto coin{[&](int height, int n) { return coins[(height - 1) * PER_HEIGHT + n]; }};
    const auto add{[&](CoinsStore& store, int height) {
        store.SetBestBlock(hash(height));
        for (int n{0}; n < PER_HEIGHT; ++n) store.AddCoin(outpoint(height, n), coin(height, n), false);
    }};

    CCoinsViewDB db_one{MemoryDb("one"), {}};
    CCoinsViewDB db_many{MemoryDb("many"), {}};
    CoinsStore store_one{&db_one, 4, true};
    CoinsStore store_many{&db_many, 4, true};
    // Returns the number of changes the run wrote.
    const auto run_to{[&](CoinsStore& store, uint64_t batch_bytes) {
        // Two heights that are in the database before the run, so that spends of their coins owe an erase.
        add(store, 1);
        add(store, 2);
        store.Sync();
        add(store, 3);
        for (int n{0}; n < PER_HEIGHT / 2; ++n) BOOST_REQUIRE(store.SpendCoin(outpoint(1, n)));
        add(store, 4);
        add(store, 5);
        // A coin the database holds and one it never held, both spent.
        BOOST_REQUIRE(store.SpendCoin(outpoint(2, 0)));
        BOOST_REQUIRE(store.SpendCoin(outpoint(4, 0)));
        add(store, 6);
        auto run{store.BeginWriteOut(hash(6))};
        BOOST_REQUIRE(run);
        store.StreamWriteOut(*run, batch_bytes);
        store.CommitWriteOut(*run);
        store.SanityCheck();
        return run->count;
    }};
    const size_t count_one{run_to(store_one, DEFAULT_DB_CACHE_BATCH)};
    const size_t count_many{run_to(store_many, /*batch_bytes=*/1)};
    BOOST_CHECK_GT(count_one, 1U);
    BOOST_CHECK_EQUAL(count_one, count_many);

    const auto check_equal{[&] {
        BOOST_CHECK(db_one.GetHeadBlocks() == db_many.GetHeadBlocks());
        BOOST_CHECK(db_one.GetBestBlock() == db_many.GetBestBlock());
        BOOST_CHECK(store_one.WrittenHead() == store_many.WrittenHead());
        for (int height{1}; height <= HEIGHTS; ++height) {
            for (int n{0}; n < PER_HEIGHT; ++n) {
                const auto one{db_one.GetCoin(outpoint(height, n))};
                const auto many{db_many.GetCoin(outpoint(height, n))};
                BOOST_REQUIRE_EQUAL(one.has_value(), many.has_value());
                if (one) BOOST_CHECK(one->out == many->out && one->nHeight == many->nHeight && one->fCoinBase == many->fCoinBase);
                BOOST_CHECK_EQUAL(store_one.HaveCoin(outpoint(height, n)), store_many.HaveCoin(outpoint(height, n)));
            }
        }
    }};
    check_equal();
    // The run wrote the tier as it is: the coins of the first height that were spent are erased and the
    // others of that height are there, as is the last height. A coin made and spent before the database
    // held it is never written.
    BOOST_CHECK(db_many.GetBestBlock() == hash(6));
    BOOST_CHECK(db_many.GetCoin(outpoint(3, 1)).has_value());
    BOOST_CHECK(db_many.GetCoin(outpoint(6, 1)).has_value());
    for (int n{0}; n < PER_HEIGHT; ++n) BOOST_CHECK_EQUAL(db_many.GetCoin(outpoint(1, n)).has_value(), n >= PER_HEIGHT / 2);
    BOOST_CHECK(!db_many.GetCoin(outpoint(2, 0)).has_value());
    BOOST_CHECK(!db_many.GetCoin(outpoint(4, 0)).has_value());
    store_many.SanityCheck();
}

//! A streamed run that ends at any of its writes, as a node that stops there leaves it, leaves a database
//! the replay completes: the marker names the run's head and the head before the run, and applying the
//! blocks between the two again, as Chainstate::ReplayBlocks() does through a cache on the database, gives
//! the database of a node that never stopped. Every write of a run of one change per chunk is tried.
BOOST_AUTO_TEST_CASE(streamed_run_cut_at_any_write_is_completed_by_a_replay)
{
    const auto hash{[](int height) { return uint256{static_cast<uint8_t>(height)}; }};
    static constexpr int HEIGHTS{6};
    static constexpr int PER_HEIGHT{8};
    static constexpr int WRITTEN{2}; //!< the height the database is at before the run
    const auto outpoint{[](int height, int n) { return COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(height * 16 + n)}), 0}; }};
    std::vector<Coin> coins;
    for (int height{1}; height <= HEIGHTS; ++height) {
        for (int n{0}; n < PER_HEIGHT; ++n) coins.push_back(RandomCoin(m_rng, height));
    }
    const auto coin{[&](int height, int n) { return coins[(height - 1) * PER_HEIGHT + n]; }};
    // The changes of a block: its coins, and at two heights spends of coins the database holds and of one
    // it never held.
    const auto block{[&](auto& view, int height, bool overwrite) {
        for (int n{0}; n < PER_HEIGHT; ++n) view.AddCoin(outpoint(height, n), coin(height, n), overwrite);
        if (height == 3) {
            for (int n{0}; n < PER_HEIGHT / 2; ++n) view.SpendCoin(outpoint(1, n));
        } else if (height == 5) {
            view.SpendCoin(outpoint(2, 0));
            view.SpendCoin(outpoint(4, 0));
        }
    }};

    // The database of a node that never stopped.
    CCoinsViewDB db_whole{MemoryDb("whole"), {}};
    {
        CCoinsViewCache cache{&db_whole};
        for (int height{1}; height <= HEIGHTS; ++height) block(cache, height, /*overwrite=*/false);
        cache.SetBestBlock(hash(HEIGHTS));
        cache.Flush();
    }

    // Returns the number of writes the run made, all of them if none failed.
    const auto run_cut_at{[&](int fail_at) {
        CCoinsViewDB db{MemoryDb("cut"), {}};
        FailingAtBase base{&db};
        CoinsStore store{&base, 4, true};
        for (int height{1}; height <= HEIGHTS; ++height) {
            store.SetBestBlock(hash(height));
            block(store, height, /*overwrite=*/false);
            if (height == WRITTEN) store.Sync();
        }
        auto run{store.BeginWriteOut(hash(HEIGHTS))};
        BOOST_REQUIRE(run);
        base.m_calls = 0;
        base.m_fail_at = fail_at;
        if (fail_at == 0) {
            store.StreamWriteOut(*run, /*batch_bytes=*/1);
            store.CommitWriteOut(*run);
            return base.m_calls;
        }
        BOOST_CHECK_THROW(store.StreamWriteOut(*run, /*batch_bytes=*/1), std::runtime_error);
        // The run is the caller's to abandon, as the write-out's thread does.
        store.AbandonWriteOut();
        BOOST_CHECK(!store.RunInFlight());
        BOOST_CHECK(store.FlushFailed());
        if (fail_at == 1) {
            // Nothing of the run is in the database.
            BOOST_CHECK(db.GetHeadBlocks().empty());
            BOOST_CHECK(db.GetBestBlock() == hash(WRITTEN));
        } else {
            BOOST_CHECK((db.GetHeadBlocks() == std::vector<uint256>{hash(HEIGHTS), hash(WRITTEN)}));
            BOOST_CHECK(db.GetBestBlock().IsNull());
        }

        // The replay: the blocks above the old head again, whatever the database holds of them.
        {
            CCoinsViewCache replay{&db};
            for (int height{WRITTEN + 1}; height <= HEIGHTS; ++height) block(replay, height, /*overwrite=*/true);
            replay.SetBestBlock(hash(HEIGHTS));
            replay.Flush();
        }
        BOOST_CHECK(db.GetHeadBlocks().empty());
        BOOST_CHECK(db.GetBestBlock() == hash(HEIGHTS));
        for (int height{1}; height <= HEIGHTS; ++height) {
            for (int n{0}; n < PER_HEIGHT; ++n) {
                BOOST_CHECK_MESSAGE(Same(db.PeekCoin(outpoint(height, n)), db_whole.PeekCoin(outpoint(height, n))),
                                    "cut at write " << fail_at << ": the database differs at coin " << n << " of height " << height);
            }
        }
        return base.m_calls;
    }};

    const int writes{run_cut_at(0)};
    // A chunk for each change, and the write that closes the marker.
    BOOST_REQUIRE_GT(writes, 2 * PER_HEIGHT);
    for (int fail_at{1}; fail_at <= writes; ++fail_at) BOOST_CHECK_EQUAL(run_cut_at(fail_at), fail_at);
}

//! As streamed_run_cut_at_any_write_is_completed_by_a_replay, for a run whose marker's two heads lie on different
//! branches. The database holds the old branch's tip, above the fork, when a reorganisation takes the old blocks
//! back below it through a child cache and connects a longer branch: the next run's marker names the new branch's tip and the old branch's. A node that stops at any of
//! the run's writes starts as Chainstate::ReplayBlocks() does with such a marker: it takes the blocks from the old
//! head down to the fork back with their undo data and applies the new branch's blocks up to the new head, which
//! gives the database of a node that never stopped. A node that stops at the run's first write has a database at
//! the old branch's tip, and the reorganisation made again does the same.
BOOST_AUTO_TEST_CASE(streamed_run_cut_across_a_fork_is_completed_by_a_replay)
{
    const auto old_hash{[](int height) { return uint256{static_cast<uint8_t>(height)}; }};
    const auto new_hash{[](int height) { return uint256{static_cast<uint8_t>(100 + height)}; }};
    static constexpr int FORK{2};
    static constexpr int OLD_TIP{4};
    static constexpr int NEW_TIP{5};
    static constexpr int PER_HEIGHT{4};
    const auto outpoint{[](int height, int n, bool new_branch) {
        return COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>((new_branch ? 0x80 : 0) + height * 16 + n)}), 0};
    }};
    const auto coin{[](int height, int n) { return Coin{CTxOut{CAmount{height * 10 + n + 1}, CScript() << OP_TRUE}, height, false}; }};
    // The old branch's blocks: their coins, and in 3 spends of coins of 1. The undo of one of them. The new
    // branch's blocks: their coins, and in 4 spends of a coin of 1 that the undo of 3 restores and of a coin of 2.
    const auto old_block{[&](auto& view, int height, bool overwrite) {
        for (int n{0}; n < PER_HEIGHT; ++n) view.AddCoin(outpoint(height, n, false), coin(height, n), overwrite);
        if (height == 3) {
            for (int n{0}; n < PER_HEIGHT / 2; ++n) view.SpendCoin(outpoint(1, n, false));
        }
    }};
    const auto old_undo{[&](auto& view, int height, bool overwrite) {
        for (int n{0}; n < PER_HEIGHT; ++n) view.SpendCoin(outpoint(height, n, false));
        if (height == 3) {
            for (int n{0}; n < PER_HEIGHT / 2; ++n) view.AddCoin(outpoint(1, n, false), coin(1, n), overwrite);
        }
    }};
    const auto new_block{[&](auto& view, int height, bool overwrite) {
        for (int n{0}; n < PER_HEIGHT; ++n) view.AddCoin(outpoint(height, n, true), coin(height, n + PER_HEIGHT), overwrite);
        if (height == 4) {
            view.SpendCoin(outpoint(1, 0, false));
            view.SpendCoin(outpoint(2, 0, false));
        }
    }};
    // From the old branch's tip to the new one's.
    const auto reorganise{[&](auto& view, bool overwrite) {
        for (int height{OLD_TIP}; height > FORK; --height) old_undo(view, height, overwrite);
        for (int height{FORK + 1}; height <= NEW_TIP; ++height) new_block(view, height, overwrite);
    }};

    // The database of a node that never stopped.
    CCoinsViewDB db_whole{MemoryDb("whole"), {}};
    {
        CCoinsViewCache cache{&db_whole};
        for (int height{1}; height <= OLD_TIP; ++height) old_block(cache, height, /*overwrite=*/false);
        reorganise(cache, /*overwrite=*/false);
        cache.SetBestBlock(new_hash(NEW_TIP));
        cache.Flush();
    }

    // Returns the number of writes the run made, all of them if none failed.
    const auto run_cut_at{[&](int fail_at) {
        CCoinsViewDB db{MemoryDb("cut"), {}};
        FailingAtBase base{&db};
        CoinsStore store{&base, 4, true};
        for (int height{1}; height <= OLD_TIP; ++height) {
            store.SetBestBlock(old_hash(height));
            old_block(store, height, /*overwrite=*/false);
            // The database holds 1, whose coins 3 spends, and then the old branch's tip.
            if (height == 1 || height == OLD_TIP) store.Sync();
        }
        // Blocks 4 and 3 disconnected towards the fork, as a disconnect does.
        {
            CCoinsViewCache child{&store};
            for (int height{OLD_TIP}; height > FORK; --height) old_undo(child, height, /*overwrite=*/false);
            child.SetBestBlock(old_hash(FORK));
            child.Flush();
        }
        for (int height{FORK + 1}; height <= NEW_TIP; ++height) {
            store.SetBestBlock(new_hash(height));
            new_block(store, height, /*overwrite=*/false);
        }
        auto run{store.BeginWriteOut(new_hash(NEW_TIP))};
        BOOST_REQUIRE(run);
        BOOST_CHECK(run->old_head == old_hash(OLD_TIP));
        base.m_calls = 0;
        base.m_fail_at = fail_at;
        if (fail_at == 0) {
            store.StreamWriteOut(*run, /*batch_bytes=*/1);
            store.CommitWriteOut(*run);
        } else {
            BOOST_CHECK_THROW(store.StreamWriteOut(*run, /*batch_bytes=*/1), std::runtime_error);
            store.AbandonWriteOut();
            if (fail_at == 1) {
                BOOST_CHECK(db.GetHeadBlocks().empty());
                BOOST_CHECK(db.GetBestBlock() == old_hash(OLD_TIP));
            } else {
                BOOST_CHECK((db.GetHeadBlocks() == std::vector<uint256>{new_hash(NEW_TIP), old_hash(OLD_TIP)}));
                BOOST_CHECK(db.GetBestBlock().IsNull());
            }
            // The old branch back to the fork and the new one up to its tip, whatever the database holds of either.
            CCoinsViewCache replay{&db};
            reorganise(replay, /*overwrite=*/true);
            replay.SetBestBlock(new_hash(NEW_TIP));
            replay.Flush();
        }
        BOOST_CHECK(db.GetHeadBlocks().empty());
        BOOST_CHECK(db.GetBestBlock() == new_hash(NEW_TIP));
        for (int height{1}; height <= NEW_TIP; ++height) {
            for (int n{0}; n < PER_HEIGHT; ++n) {
                for (const bool new_branch : {false, true}) {
                    BOOST_CHECK_MESSAGE(Same(db.PeekCoin(outpoint(height, n, new_branch)), db_whole.PeekCoin(outpoint(height, n, new_branch))),
                                        "cut at write " << fail_at << ": the database differs at coin " << n << " of height " << height
                                                        << (new_branch ? " of the new branch" : " of the old branch"));
                }
            }
        }
        return base.m_calls;
    }};

    const int writes{run_cut_at(0)};
    // A chunk for each change of the run, which carries both branches' changes, and the write that closes the marker.
    BOOST_REQUIRE_GT(writes, 2 * PER_HEIGHT);
    for (int fail_at{1}; fail_at <= writes; ++fail_at) BOOST_CHECK_EQUAL(run_cut_at(fail_at), fail_at);
}

//! A spent entry moves into a spent cell only where that saves memory: while more than a chunk of freed cells
//! waits in its shard, it keeps its cell and is counted at a cell's size, so that the pool of spent cells does
//! not grow beside cells nobody uses, which the tier's count would not see.
BOOST_AUTO_TEST_CASE(spent_entries_keep_their_cells_while_freed_cells_wait)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    CoinsStore store{&db, 1, true};
    store.SetBestBlock(uint256{1});
    const auto coin_at{[](int height) { return Coin{CTxOut{CAmount{1000}, CScript{} << OP_TRUE}, height, /*fCoinBaseIn=*/false}; }};
    const auto outpoint{[](uint8_t tx, uint32_t n) { return COutPoint{Txid::FromUint256(uint256{tx}), n}; }};
    store.AddCoin(outpoint(1, 0), coin_at(1), false);
    store.AddCoin(outpoint(1, 1), coin_at(1), false);
    store.Sync(); // in the database, clean in the store
    store.AddCoin(outpoint(2, 0), coin_at(2), false);
    // Coins made and spent again before they were written leave their cells free: more than a chunk of them.
    constexpr uint32_t FREED{400};
    for (uint32_t n{0}; n < FREED; ++n) store.AddCoin(outpoint(3, n), coin_at(2), false);
    for (uint32_t n{0}; n < FREED; ++n) BOOST_REQUIRE(store.SpendCoin(outpoint(3, n)));
    const size_t freed{store.DynamicMemoryUsage()};
    BOOST_REQUIRE(store.SpendCoin(outpoint(1, 0)));
    BOOST_CHECK_EQUAL(store.DynamicMemoryUsage(), freed);
    // New coins take the freed cells until no more than a chunk waits; a spend then moves into a spent cell.
    for (uint32_t n{0}; n < FREED; ++n) store.AddCoin(outpoint(4, n), coin_at(2), false);
    const size_t taken{store.DynamicMemoryUsage()};
    BOOST_REQUIRE(store.SpendCoin(outpoint(1, 1)));
    BOOST_CHECK_EQUAL(store.DynamicMemoryUsage(), taken - sizeof(StoredCoin));
    BOOST_CHECK(!store.HaveCoin(outpoint(1, 0)) && !store.HaveCoin(outpoint(1, 1)));
    store.SanityCheck();
}

//! A spent entry the store keeps, an erase the database is owed, lies in a spent cell: the coin's bytes come
//! off the tier's count, whichever way the spend comes (a confirmed spend, SpendCoin(), a child cache's
//! batch). A coin made over one moves it back into a cell. A run writes the erases and the entries go.
BOOST_AUTO_TEST_CASE(spent_entries_lie_in_spent_cells)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    CoinsStore store{&db, 4, true};
    store.SetBestBlock(uint256{1});
    const auto coin_at{[](int height) { return Coin{CTxOut{CAmount{1000}, CScript{} << OP_TRUE}, height, /*fCoinBaseIn=*/false}; }};
    const COutPoint x{Txid::FromUint256(uint256{10}), 0};
    const COutPoint y{Txid::FromUint256(uint256{11}), 0};
    const COutPoint z{Txid::FromUint256(uint256{12}), 0};
    for (const COutPoint& outpoint : {x, y, z}) store.AddCoin(outpoint, coin_at(1), false);
    store.Sync(); // in the database, clean in the store

    BOOST_CHECK_EQUAL(Spend(store, x), 0U);
    const size_t one_spent{store.DynamicMemoryUsage()};
    BOOST_CHECK(store.SpendCoin(y));
    BOOST_CHECK_EQUAL(store.DynamicMemoryUsage(), one_spent - sizeof(StoredCoin));
    {
        CCoinsViewCache child{&store};
        BOOST_CHECK(child.SpendCoin(z));
        child.Flush();
    }
    BOOST_CHECK_EQUAL(store.DynamicMemoryUsage(), one_spent - 2 * sizeof(StoredCoin));
    BOOST_CHECK_EQUAL(store.GetCacheSize(), 3U);
    BOOST_CHECK_EQUAL(store.GetDirtyCount(), 3U);
    BOOST_CHECK(!store.HaveCoin(x) && !store.HaveCoin(y) && !store.HaveCoin(z));
    store.SanityCheck();

    // Block 3 makes x again: back in a cell.
    BOOST_CHECK_EQUAL(Create(store, x, coin_at(3), false), 0U);
    store.SetBestBlock(uint256{3});
    BOOST_CHECK_EQUAL(store.DynamicMemoryUsage(), one_spent - sizeof(StoredCoin));
    BOOST_CHECK(store.HaveCoin(x));
    store.SanityCheck();

    // A run writes both erases and the coin: the spent entries go, the coin stays, clean.
    WriteOut(store, uint256{3});
    BOOST_CHECK_EQUAL(store.GetCacheSize(), 1U);
    BOOST_CHECK_EQUAL(store.GetDirtyCount(), 0U);
    BOOST_CHECK(!db.HaveCoin(y) && !db.HaveCoin(z));
    const auto coin{db.PeekCoin(x)};
    BOOST_REQUIRE(coin.has_value());
    BOOST_CHECK_EQUAL(coin->nHeight, 3U);
    store.SanityCheck();
}

//! The tier's byte count stays exact for coins whose scripts are on the heap, through the two paths that
//! empty an entry and keep it: a spend with no taker for the coin, and the spend of a coin made over a
//! spent entry. (An emptied coin gives its script's memory back, StoredCoin::Clear().)
BOOST_AUTO_TEST_CASE(emptied_entries_count_no_script_bytes)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    CoinsStore store{&db, 4, true};
    store.SetBestBlock(uint256{1});
    const auto big{[](int height) { return Coin{CTxOut{CAmount{1000}, CScript{} << std::vector<unsigned char>(100, 0x42)}, height, /*fCoinBaseIn=*/false}; }};
    const COutPoint x{Txid::FromUint256(uint256{10}), 0};
    store.AddCoin(x, big(1), false);
    store.Sync(); // x is in the database
    BOOST_CHECK(store.SpendCoin(x)); // no taker: the entry stays, spent and dirty
    store.SanityCheck();
    Create(store, x, big(3), false);
    store.SanityCheck();
    BOOST_CHECK_EQUAL(Spend(store, x), 0U); // the database holds x still: the entry is emptied again
    BOOST_CHECK(!store.HaveCoin(x));
    BOOST_CHECK_EQUAL(store.GetDirtyCount(), 1U);
    store.SanityCheck();
    store.Sync();
    BOOST_CHECK(!db.HaveCoin(x));
    store.SanityCheck();
}

//! A coin whose script the store keeps on the heap (over StoredCoin::INLINE bytes) goes through the tier as
//! any other: read from it, written from it by a run, read back from the database, and freed by the
//! spend, whose erase a run writes.
BOOST_AUTO_TEST_CASE(long_script_coins_through_a_run_and_a_spend)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    RunBase base{&db};
    CoinsStore store{&base, 4, true};
    store.SetBestBlock(uint256{1});
    const auto big{[](int height, unsigned char fill) { return Coin{CTxOut{CAmount{1000 + fill}, CScript{} << std::vector<unsigned char>(100, fill)}, height, /*fCoinBaseIn=*/false}; }};
    const COutPoint a{Txid::FromUint256(uint256{10}), 0};
    const COutPoint b{Txid::FromUint256(uint256{11}), 0};
    store.AddCoin(a, big(1, 0x41), false);
    store.AddCoin(b, big(1, 0x42), false);

    BOOST_CHECK(Same(store.PeekCoin(a), big(1, 0x41)));
    auto run{WriteOut(store, uint256{1})};
    BOOST_CHECK_EQUAL(base.m_writes.size(), 2U);
    for (const auto& w : base.m_writes) BOOST_CHECK(w.coin.has_value() && w.coin->out.scriptPubKey.size() > 100);
    BOOST_CHECK(Same(db.PeekCoin(a), big(1, 0x41)));
    store.SanityCheck();

    // Dropped from the tier, b is read back as it was, script and all.
    store.DropClean();
    BOOST_CHECK(Same(store.PeekCoin(b), big(1, 0x42)));

    // Spent, one from the tier and one from the database: the spends are final and the erases written.
    BOOST_CHECK(Same(store.GetCoin(a), big(1, 0x41)));
    BOOST_CHECK_EQUAL(Spend(store, a), 0U);
    BOOST_CHECK_EQUAL(Spend(store, b), 0U);
    store.SetBestBlock(uint256{2});
    BOOST_CHECK(!store.HaveCoin(a));
    BOOST_CHECK(!store.HaveCoin(b));
    store.SanityCheck();
    store.Sync();
    BOOST_CHECK(!db.HaveCoin(a));
    BOOST_CHECK(!db.HaveCoin(b));
    store.SanityCheck();
}

//! A window commit hands a create's script beside a coin that holds only its amount, height and flag
//! (CoinsStore::Change::script). The store keeps it inline up to StoredCoin::INLINE bytes and on the heap above;
//! either way the coin reads back whole, from the store and, after a write-out, from the database. A heap script's
//! coin spent and made again over the dirty erase with an inline script reads back as the new coin.
BOOST_AUTO_TEST_CASE(created_scripts_given_apart_from_their_coins)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    RunBase base{&db};
    CoinsStore store{&base, 4, true};
    store.SetBestBlock(uint256{1});
    // A push of one byte less than the inline limit is a script at the limit; a push of as many bytes is past it.
    const CScript inline_script{CScript{} << std::vector<unsigned char>(StoredCoin::INLINE - 1, 0x51)};
    const CScript heap_script{CScript{} << std::vector<unsigned char>(StoredCoin::INLINE, 0x52)};
    BOOST_REQUIRE_EQUAL(inline_script.size(), StoredCoin::INLINE);
    BOOST_REQUIRE_EQUAL(heap_script.size(), StoredCoin::INLINE + 1);
    const COutPoint a{Txid::FromUint256(uint256{10}), 0};
    const COutPoint b{Txid::FromUint256(uint256{11}), 0};
    // The changes of the block at `height`: each output's coin without its script, the script beside it.
    const auto create{[&](int height, const std::vector<std::pair<COutPoint, const CScript*>>& outputs) {
        std::vector<COutPoint> outpoints;
        std::vector<Coin> coins;
        outpoints.reserve(outputs.size());
        coins.reserve(outputs.size());
        std::vector<CoinsStore::Change> changes;
        for (const auto& [outpoint, script] : outputs) {
            outpoints.push_back(outpoint);
            Coin& coin{coins.emplace_back()};
            coin.out.nValue = 1000 + static_cast<CAmount>(outpoints.size());
            coin.nHeight = height;
            coin.fCoinBase = false;
            changes.push_back({.outpoint = &outpoints.back(), .coin = &coin, .script = script});
        }
        return store.ApplyConfirmed(std::move(changes));
    }};
    const Coin a_coin{CTxOut{1001, inline_script}, 2, /*fCoinBaseIn=*/false};
    const Coin b_coin{CTxOut{1002, heap_script}, 2, /*fCoinBaseIn=*/false};
    BOOST_CHECK_EQUAL(create(2, {{a, &inline_script}, {b, &heap_script}}), 0U);
    store.SetBestBlock(uint256{2});
    BOOST_CHECK(Same(store.PeekCoin(a), a_coin));
    BOOST_CHECK(Same(store.PeekCoin(b), b_coin));
    store.SanityCheck();
    WriteOut(store, uint256{2});
    BOOST_CHECK(Same(db.PeekCoin(a), a_coin));
    BOOST_CHECK(Same(db.PeekCoin(b), b_coin));

    // b spent (a written coin: the erase is owed), then made again over that erase with the inline script.
    BOOST_CHECK_EQUAL(Spend(store, b), 0U);
    store.SetBestBlock(uint256{3});
    BOOST_CHECK(!store.HaveCoin(b));
    const Coin b_again{CTxOut{1001, inline_script}, 4, /*fCoinBaseIn=*/false};
    BOOST_CHECK_EQUAL(create(4, {{b, &inline_script}}), 0U);
    store.SetBestBlock(uint256{4});
    BOOST_CHECK(Same(store.PeekCoin(b), b_again));
    store.SanityCheck();
    WriteOut(store, uint256{4});
    BOOST_CHECK(Same(db.PeekCoin(b), b_again));
    store.SanityCheck();
}

//! Only a coinbase may overwrite an unspent coin (the chain's two BIP30 duplicates): committed through the
//! view, the second coinbase stands and the first is overwritten for good.
BOOST_AUTO_TEST_CASE(block_apply_view_coinbase_over_a_confirmed_coin)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    CoinsStore store{&db, 4, true};
    store.SetBestBlock(uint256::ONE);
    const COutPoint cb{Txid::FromUint256(uint256{11}), 0};
    const Coin cb_coin{CTxOut{CAmount{5000}, CScript{} << OP_TRUE}, 1, /*fCoinBaseIn=*/true};
    store.AddCoin(cb, Coin{cb_coin}, false); // confirmed, dirty: the database does not have it yet
    util::NotNull pool{std::make_shared<ThreadPool>("test")}; // no workers: lookups are served inline
    BlockApplyView view{store, pool, /*deterministic=*/true};
    const CBlock block;
    const CBlockUndo undo;

    view.SetHeight(2);
    view.AddCoin(cb, Coin{CTxOut{CAmount{6000}, CScript{} << OP_TRUE}, 2, /*fCoinBaseIn=*/true}, /*possible_overwrite=*/true);
    view.SetBestBlock(uint256{2});
    view.CommitAlone(block, undo);
    view.ConfirmCommitted();
    const auto second{store.PeekCoin(cb)};
    BOOST_REQUIRE(second);
    BOOST_CHECK_EQUAL(second->out.nValue, CAmount{6000});
    BOOST_CHECK_EQUAL(second->nHeight, 2U);
    store.SanityCheck();
}

//! The view commits a valid block's changes to the store: readers see nothing
//! before, everything after, and a block whose view is given back leaves no trace.
BOOST_AUTO_TEST_CASE(block_apply_view_commits_a_block)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    CoinsStore store{&db, 4, true};
    store.SetBestBlock(uint256::ONE);
    const COutPoint old_coin{Txid::FromUint256(uint256{10}), 0};
    store.AddCoin(old_coin, RandomCoin(m_rng, 1), false);
    util::NotNull pool{std::make_shared<ThreadPool>("test")}; // no workers: lookups are served inline
    BlockApplyView view{store, pool, /*deterministic=*/true};
    const CBlock block;
    const CBlockUndo undo;

    // A block that spends old_coin, creates a and b, and spends a within itself.
    const COutPoint a{Txid::FromUint256(uint256{20}), 0};
    const COutPoint b{Txid::FromUint256(uint256{21}), 0};
    BOOST_CHECK(!view.InUse());
    view.SetHeight(2);
    BOOST_CHECK(view.InUse());
    BOOST_CHECK(view.HaveCoin(old_coin));
    Coin spent;
    BOOST_CHECK(view.SpendCoin(old_coin, &spent));
    BOOST_CHECK(!spent.IsSpent());
    view.AddCoin(a, RandomCoin(m_rng, 2), false);
    view.AddCoin(b, RandomCoin(m_rng, 2), false);
    BOOST_CHECK(view.HaveCoin(a));
    BOOST_CHECK(view.SpendCoin(a));
    BOOST_CHECK(!view.HaveCoin(a));
    view.SetBestBlock(uint256{2});
    // Readers see nothing of it yet.
    BOOST_CHECK(store.HaveCoin(old_coin));
    BOOST_CHECK(!store.HaveCoin(b));
    view.CommitAlone(block, undo);
    BOOST_CHECK(!store.HaveCoin(old_coin));
    BOOST_CHECK(store.HaveCoin(b));
    BOOST_CHECK(!store.HaveCoinInCache(a)); // created and spent inside the block: no trace
    view.ConfirmCommitted();
    BOOST_CHECK(!view.InUse());
    BOOST_CHECK(store.GetBestBlock() == uint256{2});
    store.SanityCheck();

    // A block whose view is given back leaves the store as it was.
    view.SetHeight(3);
    const COutPoint c{Txid::FromUint256(uint256{22}), 0};
    view.AddCoin(c, RandomCoin(m_rng, 3), false);
    BOOST_CHECK(view.SpendCoin(b));
    view.Release();
    BOOST_CHECK(!view.InUse());
    BOOST_CHECK(store.HaveCoin(b));
    BOOST_CHECK(!store.HaveCoinInCache(c));
    store.SanityCheck();

    // As does a view destroyed with a block.
    {
        BlockApplyView other{store, pool, true};
        other.SetHeight(3);
        other.AddCoin(c, RandomCoin(m_rng, 3), false);
        BOOST_CHECK(other.SpendCoin(b));
    }
    BOOST_CHECK(store.HaveCoin(b));
    BOOST_CHECK(!store.HaveCoinInCache(c));
    store.SanityCheck();
}

//! A block applied through UpdateCoins(), as ConnectBlock() applies one, gives the store the coins a cache over the
//! same database gets, with the same undo data: it spends a coin the store holds, a coin only the database has
//! and an output of its own, and makes an unspendable output, which neither keeps.
BOOST_AUTO_TEST_CASE(block_apply_view_matches_a_cache_through_update_coins)
{
    const COutPoint cached{Txid::FromUint256(uint256{20}), 0};
    const COutPoint on_disk{Txid::FromUint256(uint256{21}), 1};
    const Coin cached_coin{CTxOut{CAmount{5}, CScript{} << OP_TRUE}, 1, /*fCoinBaseIn=*/false};
    const Coin disk_coin{CTxOut{CAmount{7}, CScript{} << std::vector<unsigned char>(40, 0x51)}, 1, /*fCoinBaseIn=*/true};
    CCoinsViewDB db_store{MemoryDb("store"), {}};
    CCoinsViewDB db_cache{MemoryDb("cache"), {}};
    db_store.WriteRun({{on_disk, disk_coin}}, uint256::ONE, uint256::ONE, /*final=*/true);
    db_cache.WriteRun({{on_disk, disk_coin}, {cached, cached_coin}}, uint256::ONE, uint256::ONE, /*final=*/true);
    CoinsStore store{&db_store, 4, true};
    store.SetBestBlock(uint256::ONE);
    store.AddCoin(cached, Coin{cached_coin}, false);
    CCoinsViewCache cache{&db_cache};

    CBlock block;
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back();
    coinbase.vin.back().scriptSig = CScript{} << 2;
    coinbase.vout.emplace_back(CAmount{50}, CScript{} << OP_TRUE);
    block.vtx.push_back(MakeTransactionRef(coinbase));
    CMutableTransaction maker;
    maker.vin.emplace_back(cached);
    maker.vin.emplace_back(on_disk);
    maker.vout.emplace_back(CAmount{1}, CScript{} << OP_TRUE);
    maker.vout.emplace_back(CAmount{0}, CScript{} << OP_RETURN);
    maker.vout.emplace_back(CAmount{3}, CScript{} << OP_2);
    block.vtx.push_back(MakeTransactionRef(maker));
    CMutableTransaction spender;
    spender.vin.emplace_back(block.vtx[1]->GetHash(), 0);
    spender.vout.emplace_back(CAmount{1}, CScript{} << OP_TRUE);
    block.vtx.push_back(MakeTransactionRef(spender));

    util::NotNull pool{std::make_shared<ThreadPool>("test")}; // no workers: lookups are served inline
    BlockApplyView view{store, pool, /*deterministic=*/true};
    view.SetHeight(2);
    const auto apply{[&](CCoinsViewCache& coins) {
        CBlockUndo undo;
        CTxUndo coinbase_undo;
        UpdateCoins(*block.vtx[0], coins, coinbase_undo, 2);
        for (size_t i{1}; i < block.vtx.size(); ++i) UpdateCoins(*block.vtx[i], coins, undo.vtxundo.emplace_back(), 2);
        coins.SetBestBlock(uint256{2});
        return undo;
    }};
    const CBlockUndo view_undo{apply(view)};
    const CBlockUndo cache_undo{apply(cache)};
    view.CommitAlone(block, view_undo);
    view.ConfirmCommitted();

    BOOST_REQUIRE_EQUAL(view_undo.vtxundo.size(), cache_undo.vtxundo.size());
    for (size_t i{0}; i < view_undo.vtxundo.size(); ++i) {
        BOOST_REQUIRE_EQUAL(view_undo.vtxundo[i].vprevout.size(), cache_undo.vtxundo[i].vprevout.size());
        for (size_t j{0}; j < view_undo.vtxundo[i].vprevout.size(); ++j) {
            BOOST_CHECK(Same(view_undo.vtxundo[i].vprevout[j], cache_undo.vtxundo[i].vprevout[j]));
        }
    }
    std::vector<COutPoint> outpoints{cached, on_disk};
    for (const CTransactionRef& tx : block.vtx) {
        for (uint32_t n{0}; n < tx->vout.size(); ++n) outpoints.emplace_back(tx->GetHash(), n);
    }
    for (const COutPoint& outpoint : outpoints) {
        BOOST_CHECK_MESSAGE(Same(store.PeekCoin(outpoint), cache.PeekCoin(outpoint)), "mismatch at " << outpoint.ToString());
    }
    BOOST_CHECK(!store.PeekCoin(COutPoint{block.vtx[1]->GetHash(), 1}));
    BOOST_CHECK(store.GetBestBlock() == cache.GetBestBlock());
    store.SanityCheck();
}

//! A create that takes no coin to be at its outpoint and meets one is a conflict: the change is not made
//! and the report names it, and the other changes of the block are made. A create that may overwrite
//! takes the coin's place, and the report has the coin that was there.
BOOST_AUTO_TEST_CASE(create_over_a_visible_coin_is_a_conflict)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    CoinsStore store{&db, 4, true};
    store.SetBestBlock(uint256::ONE);
    const COutPoint live{Txid::FromUint256(uint256{10}), 0};
    const COutPoint vacant{Txid::FromUint256(uint256{11}), 0};
    const COutPoint other{Txid::FromUint256(uint256{12}), 0};
    const Coin first{RandomCoin(m_rng, 1)};
    store.AddCoin(live, Coin{first}, false);

    std::vector<OwnedChange> changes;
    changes.push_back({.outpoint = live, .coin = RandomCoin(m_rng, 2)});
    changes.push_back({.outpoint = vacant, .coin = RandomCoin(m_rng, 2)});
    CoinsStore::ConfirmedReport report;
    BOOST_CHECK_EQUAL(ApplyConfirmed(store, changes, &report), 1U);
    BOOST_REQUIRE_EQUAL(report.conflicted.size(), 1U);
    BOOST_CHECK(*report.conflicted[0] == live);
    BOOST_CHECK(report.overwritten.empty());
    // The coin was not touched.
    BOOST_CHECK(Assert(store.PeekCoin(live))->out == first.out);
    BOOST_CHECK(store.HaveCoin(vacant));
    store.SetBestBlock(uint256{2});
    store.SanityCheck();

    // Creates that may overwrite, one over the coin and one over nothing.
    const Coin second{CTxOut{first.out.nValue + 1, first.out.scriptPubKey}, 3, /*fCoinBaseIn=*/true};
    std::vector<OwnedChange> over;
    over.push_back({.outpoint = live, .coin = Coin{second}, .possible_overwrite = true});
    over.push_back({.outpoint = other, .coin = RandomCoin(m_rng, 3), .possible_overwrite = true});
    CoinsStore::ConfirmedReport over_report;
    BOOST_CHECK_EQUAL(ApplyConfirmed(store, over, &over_report), 0U);
    BOOST_CHECK(over_report.conflicted.empty());
    BOOST_REQUIRE_EQUAL(over_report.overwritten.size(), 1U);
    BOOST_CHECK(*over_report.overwritten[0].first == live);
    BOOST_CHECK(over_report.overwritten[0].second.out == first.out);
    BOOST_CHECK_EQUAL(over_report.overwritten[0].second.nHeight, 1U);
    BOOST_CHECK(Assert(store.PeekCoin(live))->out == second.out);
    BOOST_CHECK(store.HaveCoin(other));
    store.SetBestBlock(uint256{3});
    store.SanityCheck();
}

//! A spend is of the coin its block validated against (CoinsStore::Change::known_coin). Where the outpoint
//! was spent and made again since (a transaction made twice) the coin there is another, and the spend is
//! a conflict; so is the spend of an outpoint whose coin is spent and of one that never had a coin. The
//! conflicts are not made and the report names them; the other spends of the block are made, one of them
//! of a coin that only the database holds.
BOOST_AUTO_TEST_CASE(spend_of_another_coin_is_a_conflict)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    CoinsStore store{&db, 4, true};
    store.SetBestBlock(uint256::ONE);
    const COutPoint twice{Txid::FromUint256(uint256{10}), 0};
    const COutPoint once{Txid::FromUint256(uint256{11}), 0};
    const COutPoint stored{Txid::FromUint256(uint256{12}), 0};
    const COutPoint gone{Txid::FromUint256(uint256{13}), 0};
    const COutPoint missing{Txid::FromUint256(uint256{14}), 0};
    const Coin stored_coin{RandomCoin(m_rng, 1)};
    const Coin gone_coin{RandomCoin(m_rng, 1)};
    store.AddCoin(stored, Coin{stored_coin}, false);
    store.AddCoin(gone, Coin{gone_coin}, false);
    store.Sync();
    store.DropClean();
    BOOST_REQUIRE_EQUAL(store.GetCacheSize(), 0U); // both coins are in the database only
    store.SetBestBlock(uint256{2});
    Coin first{RandomCoin(m_rng, 2)};
    first.fCoinBase = true;
    const Coin once_coin{RandomCoin(m_rng, 2)};
    store.AddCoin(twice, Coin{first}, false);
    store.AddCoin(once, Coin{once_coin}, false);

    // Blocks 3 and 4: two coins are spent, and the outpoint of one is made again with the same output.
    BOOST_CHECK_EQUAL(Spend(store, twice), 0U);
    BOOST_CHECK_EQUAL(Spend(store, gone), 0U);
    store.SetBestBlock(uint256{3});
    Coin second{first};
    second.nHeight = 4;
    BOOST_CHECK_EQUAL(Create(store, twice, Coin{second}, false), 0U);
    store.SetBestBlock(uint256{4});

    // Block 5 spends the coins as it found them before those two blocks.
    const auto spend_of{[](const COutPoint& outpoint, const Coin& coin) {
        Coin known{coin};
        known.out.SetNull(); // spent, with the height and the coinbase flag of the coin
        return OwnedChange{.outpoint = outpoint, .coin = std::move(known), .known_coin = true};
    }};
    std::vector<OwnedChange> changes;
    changes.push_back(spend_of(twice, first));
    changes.push_back(spend_of(once, once_coin));
    changes.push_back(spend_of(stored, stored_coin));
    changes.push_back(spend_of(gone, gone_coin));
    changes.push_back(spend_of(missing, once_coin));
    CoinsStore::ConfirmedReport report;
    BOOST_CHECK_EQUAL(ApplyConfirmed(store, changes, &report), 3U);
    BOOST_CHECK_EQUAL(report.conflicted.size(), 3U);
    std::set<COutPoint> conflicted;
    for (const COutPoint* outpoint : report.conflicted) conflicted.insert(*outpoint);
    BOOST_CHECK(conflicted == (std::set<COutPoint>{twice, gone, missing}));
    // The coin made again is there still; the other spends are made.
    BOOST_CHECK_EQUAL(Assert(store.PeekCoin(twice))->nHeight, 4U);
    BOOST_CHECK(!store.HaveCoin(once));
    BOOST_CHECK(!store.HaveCoin(stored));
    store.SanityCheck();

    // Validated against the second coin, the spend is made.
    std::vector<OwnedChange> again;
    again.push_back(spend_of(twice, second));
    BOOST_CHECK_EQUAL(ApplyConfirmed(store, again), 0U);
    store.SetBestBlock(uint256{5});
    BOOST_CHECK(!store.HaveCoin(twice));
    store.Sync();
    BOOST_CHECK(!db.HaveCoin(stored));
    BOOST_CHECK(!db.HaveCoin(gone));
    store.SanityCheck();
}

//! A base that counts its reads.
class ReadCountingBase final : public CCoinsViewBacked
{
public:
    using CCoinsViewBacked::CCoinsViewBacked;
    mutable int m_reads{0};
    std::optional<Coin> GetCoin(const COutPoint& outpoint) const override
    {
        ++m_reads;
        return CCoinsViewBacked::GetCoin(outpoint);
    }
    std::optional<Coin> PeekCoin(const COutPoint& outpoint) const override
    {
        ++m_reads;
        return CCoinsViewBacked::PeekCoin(outpoint);
    }
};

//! A window block's view reads a coin that only the database holds once: the read brings the coin into the
//! tier, and the spend finds it there at the commit. Given back, the view leaves the coin as the database
//! has it. Without the switch (a block at the tip) the read leaves nothing behind and the commit reads again.
BOOST_AUTO_TEST_CASE(block_apply_view_reads_a_database_coin_once)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    ReadCountingBase base{&db};
    CoinsStore store{&base, 4, true};
    store.SetBestBlock(uint256::ONE);
    const COutPoint spent_coin{Txid::FromUint256(uint256{10}), 0};
    const COutPoint kept_coin{Txid::FromUint256(uint256{11}), 0};
    store.AddCoin(spent_coin, RandomCoin(m_rng, 1), false);
    store.AddCoin(kept_coin, RandomCoin(m_rng, 1), false);
    store.Sync();
    store.DropClean();
    BOOST_REQUIRE_EQUAL(store.GetCacheSize(), 0U); // both coins are in the database only
    util::NotNull pool{std::make_shared<ThreadPool>("test")}; // no workers: lookups are served inline
    BlockApplyView view{store, pool, /*deterministic=*/true};
    // No undo data: a spend that misses the store at the commit reads the base.
    const CBlock block;
    const CBlockUndo undo;

    base.m_reads = 0;
    view.SetHeight(2);
    view.SetKeepBaseReads(true);
    BOOST_CHECK(view.SpendCoin(spent_coin));
    BOOST_CHECK_EQUAL(base.m_reads, 1);
    BOOST_CHECK(store.HaveCoinInCache(spent_coin)); // clean, as the database has it
    view.SetBestBlock(uint256{2});
    view.CommitAlone(block, undo);
    view.ConfirmCommitted();
    BOOST_CHECK_EQUAL(base.m_reads, 1); // the commit found the entry
    BOOST_CHECK(!store.HaveCoin(spent_coin));
    store.SanityCheck();
    store.Sync();
    BOOST_CHECK(!db.PeekCoin(spent_coin).has_value()); // the erase was owed and is written

    base.m_reads = 0;
    view.SetHeight(3);
    view.SetKeepBaseReads(true);
    BOOST_CHECK(view.SpendCoin(kept_coin));
    BOOST_CHECK_EQUAL(base.m_reads, 1);
    view.Release();
    BOOST_CHECK(store.HaveCoin(kept_coin));
    BOOST_CHECK_EQUAL(base.m_reads, 1);
    store.SanityCheck();
    store.Sync();
    BOOST_CHECK(db.PeekCoin(kept_coin).has_value());

    // The switch went with the block: the next one reads as at the tip.
    store.DropClean();
    BOOST_REQUIRE(!store.HaveCoinInCache(kept_coin));
    base.m_reads = 0;
    view.SetHeight(3);
    BOOST_CHECK(view.SpendCoin(kept_coin));
    BOOST_CHECK_EQUAL(base.m_reads, 1);
    BOOST_CHECK(!store.HaveCoinInCache(kept_coin));
    view.SetBestBlock(uint256{3});
    view.CommitAlone(block, undo);
    BOOST_CHECK_EQUAL(base.m_reads, 2);
    view.ConfirmCommitted();
    BOOST_CHECK(!store.HaveCoin(kept_coin));
    store.SanityCheck();
}

//! A base whose read of one outpoint waits, once, until the test lets it go, and that counts its reads by kind:
//! GetCoin() is the store's read that keeps the coin, PeekCoin() the one that does not.
class GatedBase final : public CCoinsViewBacked
{
public:
    using CCoinsViewBacked::CCoinsViewBacked;
    COutPoint m_gated;
    std::shared_future<void> m_open;
    mutable std::promise<void> m_entered;
    mutable std::atomic<int> m_gets{0};
    mutable std::atomic<int> m_peeks{0};
    mutable std::atomic<bool> m_gated_read_done{false};
    std::optional<Coin> GetCoin(const COutPoint& outpoint) const override
    {
        ++m_gets;
        return Gated(outpoint, [&] { return CCoinsViewBacked::GetCoin(outpoint); });
    }
    std::optional<Coin> PeekCoin(const COutPoint& outpoint) const override
    {
        ++m_peeks;
        return Gated(outpoint, [&] { return CCoinsViewBacked::PeekCoin(outpoint); });
    }

private:
    mutable std::atomic_flag m_gate_taken{};
    template <typename F>
    std::optional<Coin> Gated(const COutPoint& outpoint, F read) const
    {
        if (outpoint != m_gated || m_gate_taken.test_and_set()) return read();
        m_entered.set_value();
        m_open.wait();
        std::optional<Coin> coin{read()};
        m_gated_read_done = true;
        return coin;
    }
};

//! The view's reset, with a prefetch worker reading the base for the view, waits for that read before it clears
//! the block's state (BlockApplyView::Reset()), and the next block reads as the reset left the view: the first
//! block's read kept its coin in the store (SetKeepBaseReads()), the next block's leaves nothing there.
BOOST_AUTO_TEST_CASE(block_apply_view_reset_waits_for_its_prefetch)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    const COutPoint first{Txid::FromUint256(uint256{10}), 0};
    const COutPoint second{Txid::FromUint256(uint256{11}), 0};
    {
        CCoinsViewCache cache{&db};
        cache.AddCoin(first, RandomCoin(m_rng, 1), false);
        cache.AddCoin(second, RandomCoin(m_rng, 1), false);
        cache.SetBestBlock(uint256::ONE);
        cache.Flush();
    }
    GatedBase base{&db};
    base.m_gated = first;
    std::promise<void> open;
    base.m_open = open.get_future().share();
    std::future<void> entered{base.m_entered.get_future()};
    CoinsStore store{&base, 4, true};
    store.SetBestBlock(uint256::ONE);
    util::NotNull pool{std::make_shared<ThreadPool>("test")};
    pool->Start(2);
    // A block whose one transaction after the coinbase spends `outpoint`.
    const auto spending{[](const COutPoint& outpoint) {
        CMutableTransaction coinbase;
        coinbase.vin.emplace_back();
        coinbase.vout.emplace_back(1, CScript{} << OP_TRUE);
        CMutableTransaction tx;
        tx.vin.emplace_back(outpoint);
        tx.vout.emplace_back(1, CScript{} << OP_TRUE);
        CBlock block;
        block.vtx = {MakeTransactionRef(std::move(coinbase)), MakeTransactionRef(std::move(tx))};
        return block;
    }};
    const CBlock block_first{spending(first)};
    const CBlock block_second{spending(second)};
    {
        BlockApplyView view{store, pool, /*deterministic=*/true};
        view.SetHeight(2);
        view.SetKeepBaseReads(true);
        std::thread opener;
        {
            const auto guard{view.StartFetching(block_first)};
            // A worker reads `first` from the base for the view, and waits there.
            entered.wait();
            opener = std::thread{[&open] { open.set_value(); }};
        } // the view's reset
        BOOST_CHECK(base.m_gated_read_done); // the reset returned after the read
        opener.join();
        BOOST_CHECK(!view.InUse());
        BOOST_CHECK_EQUAL(base.m_gets.load(), 1);
        BOOST_CHECK_EQUAL(base.m_peeks.load(), 0);
        BOOST_CHECK(store.HaveCoinInCache(first)); // kept, clean, as the switch asked

        // The reset cleared the switch: the next block's read peeks and leaves nothing in the store.
        view.SetHeight(3);
        {
            const auto guard{view.StartFetching(block_second)};
            BOOST_CHECK(view.HaveCoin(second));
        }
        BOOST_CHECK_EQUAL(base.m_gets.load(), 1);
        BOOST_CHECK_EQUAL(base.m_peeks.load(), 1);
        BOOST_CHECK(!store.HaveCoinInCache(second));
    }
    pool->Stop();
    store.SanityCheck();
}

//! A base whose read of one outpoint, once, takes the coin and then waits until the test lets it go: the reader
//! holds what the base had before anything the test does meanwhile.
class LateReturnBase final : public CCoinsViewBacked
{
public:
    using CCoinsViewBacked::CCoinsViewBacked;
    COutPoint m_gated;
    std::shared_future<void> m_open;
    mutable std::promise<void> m_entered;
    std::optional<Coin> GetCoin(const COutPoint& outpoint) const override
    {
        std::optional<Coin> coin{CCoinsViewBacked::GetCoin(outpoint)};
        if (outpoint == m_gated && !m_gate_taken.test_and_set()) {
            m_entered.set_value();
            m_open.wait();
        }
        return coin;
    }

private:
    mutable std::atomic_flag m_gate_taken{};
};

//! A lookup that misses reads the base with the shard unlocked (GetCoin()). Meanwhile the owner spends the coin,
//! which brings it into the tier, and a run's chunk or a flush writes the erase and drops the spent entry: the
//! lookup holds a coin that neither the tier nor the database has any more. It looks again, as the shard's count
//! of settles moved, and finds the coin gone; taking what it read would put the spent coin back in the tier,
//! clean, over a database without it.
BOOST_AUTO_TEST_CASE(lookup_across_a_settle_looks_again)
{
    const COutPoint x{Txid::FromUint256(uint256{40}), 0};
    // `land` writes the spend: a run or a flush.
    const auto lookup_across{[&](const std::function<void(CoinsStore&)>& land) {
        CCoinsViewDB db{MemoryDb("store"), {}};
        {
            CCoinsViewCache cache{&db};
            cache.AddCoin(x, RandomCoin(m_rng, 1), false);
            cache.SetBestBlock(uint256{1});
            cache.Flush();
        }
        LateReturnBase base{&db};
        base.m_gated = x;
        std::promise<void> open;
        base.m_open = open.get_future().share();
        std::future<void> entered{base.m_entered.get_future()};
        CoinsStore store{&base, 4, true};
        store.SetBestBlock(uint256{1});
        std::optional<Coin> seen;
        std::thread reader{[&] { seen = store.GetCoin(x); }};
        // The reader missed, and holds the coin the base had.
        entered.wait();
        store.SetBestBlock(uint256{2});
        BOOST_CHECK(store.SpendCoin(x));
        land(store);
        BOOST_CHECK(!db.HaveCoin(x));
        open.set_value();
        reader.join();
        BOOST_CHECK(!seen);
        BOOST_CHECK(!store.HaveCoinInCache(x));
        store.SanityCheck();
    }};
    lookup_across([](CoinsStore& store) { WriteOut(store, uint256{2}); });
    lookup_across([](CoinsStore& store) { store.Flush(); });
}

//! A block connected alone gives its undo data to the commit: the spend of a coin that only the database
//! holds is made from the coin there, without a second read of the base, and the erase is owed and
//! written. Undo data that does not fit the block or one of its transactions is not used, and the commit
//! reads the base as it does without any. A coin given for the spend that is not the one the block
//! validated against is a conflict.
BOOST_AUTO_TEST_CASE(block_apply_view_takes_a_missed_coin_from_the_undo)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    ReadCountingBase base{&db};
    CoinsStore store{&base, 4, true};
    store.SetBestBlock(uint256::ONE);
    const Coin coin{RandomCoin(m_rng, 1)};

    // A block: a coinbase and one transaction that spends a coin of the block's own, with the undo data
    // of that spend.
    struct Alone {
        COutPoint outpoint;
        CBlock block;
        CBlockUndo undo;
    };
    const auto make_block{[&](uint8_t n) {
        Alone made;
        made.outpoint = COutPoint{Txid::FromUint256(uint256{n}), 0};
        store.AddCoin(made.outpoint, Coin{coin}, false);
        made.block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
        CMutableTransaction spender;
        spender.vin.emplace_back(made.outpoint);
        made.block.vtx.push_back(MakeTransactionRef(spender));
        made.undo.vtxundo.emplace_back();
        made.undo.vtxundo[0].vprevout.push_back(coin);
        return made;
    }};
    const Alone fits{make_block(10)};
    // Undo data for another number of transactions is not the block's.
    Alone other_count{make_block(11)};
    other_count.undo.vtxundo.emplace_back();
    // Nor is a transaction's undo data with another number of coins than the transaction has inputs.
    Alone longer{make_block(12)};
    longer.undo.vtxundo[0].vprevout.push_back(coin);
    const COutPoint wrong{Txid::FromUint256(uint256{13}), 0};
    store.AddCoin(wrong, Coin{coin}, false);
    store.Sync();
    store.DropClean();
    BOOST_REQUIRE_EQUAL(store.GetCacheSize(), 0U); // the coins are in the database only
    util::NotNull pool{std::make_shared<ThreadPool>("test")}; // no workers: lookups are served inline
    BlockApplyView view{store, pool, /*deterministic=*/true};

    // The block connected and committed: the reads of the base that took.
    int height{1};
    const auto commit{[&](const Alone& alone) {
        ++height;
        base.m_reads = 0;
        view.SetHeight(height);
        BOOST_CHECK(view.SpendCoin(alone.outpoint));
        BOOST_CHECK_EQUAL(base.m_reads, 1);
        BOOST_CHECK(!store.HaveCoinInCache(alone.outpoint)); // at the tip the lookup leaves nothing behind
        view.SetBestBlock(uint256{static_cast<uint8_t>(height)});
        view.CommitAlone(alone.block, alone.undo);
        const int reads{base.m_reads};
        view.ConfirmCommitted();
        BOOST_CHECK(!store.HaveCoin(alone.outpoint));
        store.SanityCheck();
        return reads;
    }};
    BOOST_CHECK_EQUAL(commit(fits), 1); // the commit took the coin from the undo data
    store.Sync();
    BOOST_CHECK(!db.PeekCoin(fits.outpoint).has_value()); // the erase was owed and is written
    BOOST_CHECK_EQUAL(commit(other_count), 2);
    BOOST_CHECK_EQUAL(commit(longer), 2);
    store.Sync();
    BOOST_CHECK(!db.PeekCoin(other_count.outpoint).has_value());
    BOOST_CHECK(!db.PeekCoin(longer.outpoint).has_value());

    // A coin given for a spend that misses the store, and not the one the block validated its spend
    // against: a conflict, as for any other coin met in place of the known one. Nothing is spent and the
    // base is not asked.
    Coin known{coin};
    known.out.SetNull();
    Coin given{coin};
    given.fCoinBase = true;
    std::vector<CoinsStore::Change> changes;
    changes.push_back({.outpoint = &wrong, .coin = &known, .possible_overwrite = false, .known_coin = true});
    CoinsStore::ConfirmedReport report;
    base.m_reads = 0;
    BOOST_CHECK_EQUAL(store.ApplyConfirmed(std::move(changes), &report, [&](const COutPoint&) -> const Coin* { return &given; }), 1U);
    BOOST_CHECK_EQUAL(base.m_reads, 0);
    BOOST_REQUIRE_EQUAL(report.conflicted.size(), 1U);
    BOOST_CHECK(*report.conflicted[0] == wrong);
    BOOST_CHECK(store.HaveCoin(wrong));
    store.SanityCheck();
}

BOOST_AUTO_TEST_CASE(block_apply_view_takes_the_missed_coins_of_several_inputs_from_the_undo)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    ReadCountingBase base{&db};
    CoinsStore store{&base, 4, true};
    // Three coins, each made at a height of its own: one is told from another.
    std::vector<COutPoint> outpoints;
    std::vector<Coin> coins;
    for (uint8_t i{0}; i < 3; ++i) {
        store.SetBestBlock(uint256{static_cast<uint8_t>(1 + i)});
        outpoints.emplace_back(Txid::FromUint256(uint256{static_cast<uint8_t>(20 + i)}), 0);
        coins.push_back(RandomCoin(m_rng, 1 + i));
        store.AddCoin(outpoints.back(), Coin{coins.back()}, false);
    }
    store.Sync();
    store.DropClean();
    BOOST_REQUIRE_EQUAL(store.GetCacheSize(), 0U); // the coins are in the database only
    util::NotNull pool{std::make_shared<ThreadPool>("test")}; // no workers: lookups are served inline
    BlockApplyView view{store, pool, /*deterministic=*/true};

    // The block: a coinbase, a transaction with two inputs and one with one. The undo data has an entry
    // for each transaction but the coinbase, with a coin for each input in the inputs' order.
    CBlock block;
    block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
    CMutableTransaction two_inputs;
    two_inputs.vin.emplace_back(outpoints[0]);
    two_inputs.vin.emplace_back(outpoints[1]);
    block.vtx.push_back(MakeTransactionRef(two_inputs));
    CMutableTransaction one_input;
    one_input.vin.emplace_back(outpoints[2]);
    block.vtx.push_back(MakeTransactionRef(one_input));
    CBlockUndo undo;
    undo.vtxundo.resize(2);
    undo.vtxundo[0].vprevout.push_back(coins[0]);
    undo.vtxundo[0].vprevout.push_back(coins[1]);
    undo.vtxundo[1].vprevout.push_back(coins[2]);

    // One read for each coin, at the lookups; the commit takes all three from the undo data. Each is the
    // coin its input was validated against, which the commit would meet as a conflict otherwise: none
    // went to another input's outpoint.
    base.m_reads = 0;
    view.SetHeight(4);
    for (const COutPoint& outpoint : outpoints) BOOST_CHECK(view.SpendCoin(outpoint));
    BOOST_CHECK_EQUAL(base.m_reads, 3);
    view.SetBestBlock(uint256{4});
    view.CommitAlone(block, undo);
    BOOST_CHECK_EQUAL(base.m_reads, 3);
    view.ConfirmCommitted();
    store.SanityCheck();
    for (const COutPoint& outpoint : outpoints) BOOST_CHECK(!store.HaveCoin(outpoint));
    store.Sync();
    for (const COutPoint& outpoint : outpoints) BOOST_CHECK(!db.HaveCoin(outpoint));
}

//! A StoredCoin gives back the coin assigned to it, byte for byte, whatever the script's length and whatever it
//! held before: inline up to StoredCoin::INLINE bytes, on the heap beyond; it reports heap memory only for a
//! script on the heap.
BOOST_AUTO_TEST_CASE(stored_coin_round_trip)
{
    const auto make_coin{[](size_t script_size, CAmount value, uint32_t height, bool coinbase) {
        CScript script;
        for (size_t i{0}; i < script_size; ++i) script.push_back(static_cast<unsigned char>(i * 7 + script_size));
        return Coin{CTxOut{value, script}, static_cast<int>(height), coinbase};
    }};
    const auto same{[](const Coin& a, const Coin& b) {
        return a.out == b.out && a.nHeight == b.nHeight && a.fCoinBase == b.fCoinBase && a.IsSpent() == b.IsSpent();
    }};
    std::vector<size_t> sizes;
    for (size_t size{0}; size <= 40; ++size) sizes.push_back(size);
    sizes.push_back(255);
    sizes.push_back(256);
    sizes.push_back(10000);
    for (const size_t size : sizes) {
        for (const bool coinbase : {false, true}) {
            const Coin coin{make_coin(size, 50 * COIN + static_cast<CAmount>(size), (1u << 31) - 1 - static_cast<uint32_t>(size), coinbase)};
            StoredCoin stored;
            stored = coin;
            BOOST_CHECK(same(stored.ToCoin(coin.nHeight), coin));
            BOOST_CHECK(!stored.IsSpent());
            BOOST_CHECK_EQUAL(stored.fCoinBase, coin.fCoinBase);
            BOOST_CHECK_EQUAL(stored.DynamicMemoryUsage() == 0, size <= StoredCoin::INLINE);
            // Assignments over a coin with a script of the other kind, inline over heap and heap over inline.
            StoredCoin other;
            other = make_coin(size <= StoredCoin::INLINE ? 100 : 10, 1, 1, false);
            other = coin;
            BOOST_CHECK(same(other.ToCoin(coin.nHeight), coin));
            other = make_coin(size <= StoredCoin::INLINE ? 100 : 10, 2, 2, true);
            BOOST_CHECK(same(other.ToCoin(2), make_coin(size <= StoredCoin::INLINE ? 100 : 10, 2, 2, true)));
            other.Clear();
            BOOST_CHECK(other.IsSpent());
            BOOST_CHECK(same(other.ToCoin(0), Coin{}));
            BOOST_CHECK_EQUAL(other.DynamicMemoryUsage(), 0U);
        }
    }
    // A spent coin, and the default.
    BOOST_CHECK(StoredCoin{}.IsSpent());
    StoredCoin spent;
    spent = Coin{};
    BOOST_CHECK(same(spent.ToCoin(0), Coin{}));
    // The standard output scripts of up to StoredCoin::INLINE bytes are inline: P2WPKH, P2SH and P2PKH.
    const std::vector<unsigned char> hash20(20, 0x5a);
    for (const CScript& standard : {CScript() << OP_0 << hash20, CScript() << OP_HASH160 << hash20 << OP_EQUAL,
                                    CScript() << OP_DUP << OP_HASH160 << hash20 << OP_EQUALVERIFY << OP_CHECKSIG}) {
        const Coin coin{CTxOut{1, standard}, 1, false};
        StoredCoin stored;
        stored = coin;
        BOOST_CHECK_EQUAL(stored.DynamicMemoryUsage(), 0U);
        BOOST_CHECK(same(stored.ToCoin(coin.nHeight), coin));
    }
}

//! The standard outputs over StoredCoin::INLINE bytes are kept by their 32 bytes and made again exactly; a script that
//! only resembles one is kept on the heap as it is. The amount takes seven bytes: every amount an output may carry.
BOOST_AUTO_TEST_CASE(stored_coin_kinds_round_trip)
{
    const auto same{[](const Coin& a, const Coin& b) {
        return a.out == b.out && a.nHeight == b.nHeight && a.fCoinBase == b.fCoinBase && a.IsSpent() == b.IsSpent();
    }};
    std::vector<unsigned char> hash32(32), key33(33);
    for (size_t i{0}; i < hash32.size(); ++i) hash32[i] = static_cast<unsigned char>(i * 13 + 1);
    for (size_t i{0}; i < key33.size(); ++i) key33[i] = static_cast<unsigned char>(i * 7 + 3);
    const auto key_with{[&](unsigned char prefix) { auto key{key33}; key[0] = prefix; return key; }};
    std::vector<unsigned char> hash31(hash32.begin(), hash32.end() - 1), hash33(33, 0x42);
    std::copy(hash32.begin(), hash32.end(), hash33.begin());
    const std::vector<std::pair<CScript, bool>> scripts{
        {CScript() << OP_0 << hash32, true},
        {CScript() << OP_1 << hash32, true},
        {CScript() << key_with(0x02) << OP_CHECKSIG, true},
        {CScript() << key_with(0x03) << OP_CHECKSIG, true},
        {CScript() << OP_2 << hash32, false},                    // a witness version without its kind
        {CScript() << OP_0 << hash31 << OP_NOP, false},          // 34 bytes, the push not of 32
        {CScript() << key_with(0x04) << OP_CHECKSIG, false},     // 35 bytes, no compressed key
        {CScript() << key_with(0x02) << OP_CHECKSIGVERIFY, false},
        {CScript() << hash33 << OP_DROP, false},                 // 35 bytes, a push of 33 that is no key
    };
    for (const auto& [script, kept_inline] : scripts) {
        for (const CAmount amount : {CAmount{0}, CAmount{1}, MAX_MONEY, CAmount{(int64_t{1} << 56) - 2}}) {
            const Coin coin{CTxOut{amount, script}, 123456, /*fCoinBaseIn=*/true};
            StoredCoin stored;
            stored = coin;
            BOOST_CHECK(same(stored.ToCoin(coin.nHeight), coin));
            BOOST_CHECK_EQUAL(stored.DynamicMemoryUsage() == 0, kept_inline);
            BOOST_CHECK_EQUAL(stored.Amount(), amount);
        }
    }
}

//! A cell's links hold its number, not its address (CoinsStore::CellPool::At()): with more entries
//! than one region of cells holds, numbers of several regions are in the chains, and every entry is still
//! found, spent and counted where it belongs.
BOOST_AUTO_TEST_CASE(cell_numbers_span_regions)
{
    CCoinsViewDB db{MemoryDb("store"), {}};
    CoinsStore store{&db, 4, true};
    static constexpr uint32_t COINS{700'000};
    const auto outpoint{[](uint32_t i) { return COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(i % 251)}), i}; }};
    for (uint32_t i{0}; i < COINS; ++i) {
        const int height{static_cast<int>(1 + i / 100'000)};
        if (i % 100'000 == 0) store.SetBestBlock(uint256{static_cast<uint8_t>(height)});
        store.AddCoin(outpoint(i), Coin{CTxOut{CAmount{i + 1}, CScript() << OP_TRUE}, height, false}, false);
    }
    BOOST_CHECK_EQUAL(store.GetCacheSize(), COINS);
    store.SanityCheck();
    // Written, the coins are no longer fresh: a spend keeps its entry as an erase owed to the database.
    store.Sync();
    BOOST_CHECK_EQUAL(store.GetDirtyCount(), 0U);
    // Spends make clean entries dirty.
    store.SetBestBlock(uint256{100});
    uint32_t spent{0};
    for (uint32_t i{0}; i < COINS; i += 3) {
        BOOST_REQUIRE(store.SpendCoin(outpoint(i)));
        ++spent;
    }
    BOOST_CHECK_EQUAL(store.GetCacheSize(), COINS);
    BOOST_CHECK_EQUAL(store.GetDirtyCount(), spent);
    store.SanityCheck();
    for (uint32_t i{0}; i < COINS; ++i) {
        const Coin& coin{store.AccessCoin(outpoint(i))};
        if (i % 3 == 0) {
            BOOST_REQUIRE(coin.IsSpent());
        } else {
            BOOST_REQUIRE_EQUAL(coin.out.nValue, CAmount{i + 1});
        }
    }
    // Written out and evicted, every node goes back: the erases leave the database, no clean entry is left.
    store.Sync();
    store.SanityCheck();
    BOOST_CHECK(!db.HaveCoin(outpoint(0)));
    BOOST_CHECK(db.HaveCoin(outpoint(1)));
    store.DropClean();
    BOOST_CHECK_EQUAL(store.GetCacheSize(), 0U);
    store.SanityCheck();
}

//! A write-out run that is not final leaves the database without a best block until a later run closes its marker:
//! there is then no block whose UTXO set the database holds, and the statistics are not given, for any hash type.
//! Before the run opens the marker and after the final one closes it, they are.
BOOST_FIXTURE_TEST_CASE(utxo_stats_refused_while_a_run_marker_is_open, TestChain100Setup)
{
    CCoinsViewDB db{MemoryDb("stats"), {}};
    node::BlockManager& blockman{m_node.chainman->m_blockman};
    const auto [tip_hash, tip_height]{WITH_LOCK(::cs_main, return std::pair(m_node.chainman->ActiveTip()->GetBlockHash(), m_node.chainman->ActiveHeight()))};
    const auto write{[&](uint8_t txid, bool final) {
        std::vector<CoinWrite> writes;
        writes.push_back({COutPoint{Txid::FromUint256(uint256{txid}), 0}, Coin{CTxOut{CAmount{1000}, CScript{} << OP_TRUE}, 1, /*fCoinBaseIn=*/false}});
        db.WriteRun(writes, tip_hash, tip_hash, final);
    }};
    const auto stats{[&](kernel::CoinStatsHashType type) { return kernel::ComputeUTXOStats(type, db, blockman); }};
    write(10, /*final=*/true);
    const auto before{stats(kernel::CoinStatsHashType::HASH_SERIALIZED)};
    BOOST_REQUIRE(before);
    BOOST_CHECK_EQUAL(before->nHeight, tip_height);
    BOOST_CHECK_EQUAL(before->coins_count, 1U);

    // A cursor taken before the run reads the database as it was then, best block and coins.
    auto cursor{db.Cursor()};
    write(11, /*final=*/false);
    BOOST_CHECK(db.GetBestBlock().IsNull());
    for (const auto type : {kernel::CoinStatsHashType::HASH_SERIALIZED, kernel::CoinStatsHashType::MUHASH, kernel::CoinStatsHashType::NONE}) {
        BOOST_CHECK(!stats(type));
    }
    BOOST_CHECK(cursor->GetBestBlock() == tip_hash);
    const auto from_cursor{kernel::ComputeUTXOStats(kernel::CoinStatsHashType::HASH_SERIALIZED, db, blockman, {}, std::move(cursor))};
    BOOST_REQUIRE(from_cursor);
    BOOST_CHECK_EQUAL(from_cursor->nHeight, tip_height);
    BOOST_CHECK_EQUAL(from_cursor->coins_count, 1U);

    db.WriteRun({}, tip_hash, tip_hash, /*final=*/true);
    const auto after{stats(kernel::CoinStatsHashType::HASH_SERIALIZED)};
    BOOST_REQUIRE(after);
    BOOST_CHECK_EQUAL(after->nHeight, tip_height);
    BOOST_CHECK_EQUAL(after->coins_count, 2U);
}

BOOST_AUTO_TEST_SUITE_END()
