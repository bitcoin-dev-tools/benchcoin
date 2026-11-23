// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coinsstore.h>

#include <logging.h>
#include <memusage.h>
#include <util/check.h>
#include <util/threadpool.h>


#include <algorithm>
#include <condition_variable>
#include <exception>
#include <functional>
#include <unordered_map>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

#ifndef WIN32
#include <sys/mman.h>
#endif

CoinsStore::CoinsStore(CCoinsView* base_view, size_t shards, bool deterministic)
    : CCoinsViewCache(base_view, deterministic), m_key_hasher{deterministic}, m_shards(std::max<size_t>(1, shards))
{
    for (Shard& shard : m_shards) {
        LOCK(shard.mutex);
        shard.map.Use(m_pools, m_key_hasher);
    }
}

// ---------------------------------------------------------------------------------------------------------
// Entry bookkeeping

CoinsStore::Totals& CoinsStore::MyTotals() const
{
    // Stripes are dealt in turn; threads beyond their number share, which costs a shared line and nothing else.
    static std::atomic<size_t> next{0};
    static thread_local const size_t stripe{next.fetch_add(1, std::memory_order_relaxed) % TOTALS_STRIPES};
    return m_totals[stripe];
}

size_t CoinsStore::SumTotals(std::atomic<int64_t> Totals::* field) const
{
    int64_t total{0};
    for (const Totals& totals : m_totals) total += (totals.*field).load(std::memory_order_relaxed);
    // Read beside a change under way, an addition can be missed whose removal is seen.
    return static_cast<size_t>(std::max<int64_t>(0, total));
}

void* CoinsStore::HintedRegion(size_t bytes)
{
    assert(bytes != 0 && bytes % HUGE_PAGE_BYTES == 0);
    void* region{::operator new(bytes, std::align_val_t{HUGE_PAGE_BYTES})};
#ifdef MADV_HUGEPAGE
    // Advice the system is free to ignore, as it does where transparent huge pages are off.
    (void)madvise(region, bytes, MADV_HUGEPAGE);
#endif
    return region;
}

CoinsStore::PoolRegions::~PoolRegions()
{
    for (const auto& region : m_regions) {
        if (std::byte* const base{region.load(std::memory_order_relaxed)}) FreeRegion(base);
    }
}

uint32_t CoinsStore::PoolRegions::Chunk()
{
    LOCK(m_mutex);
    if (m_left < m_chunk) {
        // The rest of the region, less than a chunk, is left behind; the top bit of a number is the kind's.
        const size_t max_regions{std::min(MAX_REGIONS, size_t{1} << (31 - m_slot_bits))};
        if (m_regions_taken == max_regions) {
            // Every region number of the pool is used.
            LogError("The coins cache has used all %u regions of %u MiB it can number (%u GiB of cells); it is not given "
                     "more memory than that.", max_regions, NODE_REGION_BYTES >> 20, (uint64_t{max_regions} * NODE_REGION_BYTES) >> 30);
            std::abort();
        }
        m_regions[m_regions_taken].store(static_cast<std::byte*>(HintedRegion(NODE_REGION_BYTES)), std::memory_order_relaxed);
        m_next = m_kind | (m_regions_taken++ << m_slot_bits) | 1;
        m_left = m_slots - 1;
    }
    m_left -= m_chunk;
    return std::exchange(m_next, m_next + m_chunk);
}

void CoinsStore::AddUsage(Shard& shard, int64_t bytes) const
{
    AssertLockHeld(shard.mutex);
    MyTotals().bytes.fetch_add(bytes, std::memory_order_relaxed);
}

void CoinsStore::Resized(Shard& shard) const
{
    AssertLockHeld(shard.mutex);
    // A cell for each entry and the bucket array.
    const size_t entries{shard.map.size()};
    const size_t buckets{shard.map.bucket_count()};
    if (entries == shard.entries && buckets == shard.buckets) return;
    const int64_t delta{static_cast<int64_t>(entries) - static_cast<int64_t>(shard.entries)};
    int64_t bytes{NODE_BYTES * delta};
    if (buckets != shard.buckets) {
        bytes += static_cast<int64_t>(memusage::MallocUsage(Map::BUCKET_BYTES * buckets)) - static_cast<int64_t>(memusage::MallocUsage(Map::BUCKET_BYTES * shard.buckets));
    }
    Totals& totals{MyTotals()};
    totals.entries.fetch_add(delta, std::memory_order_relaxed);
    totals.bytes.fetch_add(bytes, std::memory_order_relaxed);
    shard.entries = entries;
    shard.buckets = buckets;
}

int64_t CoinsStore::DirtyBytes(const Entry& entry)
{
    // The node and the coin's script, as DynamicMemoryUsage() counts them. A spent cell is counted as a cell
    // less what it saves (SpendLocked()).
    if (entry.spent_cell) return NODE_BYTES - static_cast<int64_t>(Map::SPENT_SAVING);
    return NODE_BYTES + static_cast<int64_t>(Stored(entry).DynamicMemoryUsage());
}

void CoinsStore::Detach(Shard& shard, Node& node) const
{
    AssertLockHeld(shard.mutex);
    Entry& entry{node.second};
    if (entry.dirty) {
        Assert(shard.dirty_count > 0);
        --shard.dirty_count;
        MyTotals().dirty.fetch_sub(1, std::memory_order_relaxed);
    }
    entry.detached = 1;
}

void CoinsStore::Attach(Shard& shard, Node& node) const
{
    AssertLockHeld(shard.mutex);
    Entry& entry{node.second};
    Assume(entry.detached != 0);
    if (entry.dirty) {
        ++shard.dirty_count;
        MyTotals().dirty.fetch_add(1, std::memory_order_relaxed);
    }
    entry.detached = 0;
}

void CoinsStore::EraseDetached(Shard& shard, Map::iterator it) const
{
    AssertLockHeld(shard.mutex);
    Assume(it->second.detached != 0);
    // A run holds a pointer to every entry it collected until their chunk settles.
    Assert(!it->second.collected);
    // Resized() takes a whole cell off; a spent cell was counted as less.
    if (it->second.spent_cell) AddUsage(shard, Map::SPENT_SAVING);
    shard.map.erase(it);
    Resized(shard);
}

void CoinsStore::EraseEntry(Shard& shard, Map::iterator it) const
{
    AssertLockHeld(shard.mutex);
    Entry& entry{it->second};
    Detach(shard, *it);
    SubUsage(shard, CoinUsage(entry));
    EraseDetached(shard, it);
}

// ---------------------------------------------------------------------------------------------------------
// Lookups

std::optional<Coin> CoinsStore::SeenCoin(const Node& node)
{
    if (SpentEntry(node.second)) return std::nullopt;
    return CoinOf(node);
}

std::optional<Coin> CoinsStore::GetCoin(const COutPoint& outpoint) const
{
    Shard& shard{ShardFor(outpoint)};
    while (true) {
        uint64_t settles;
        {
            LOCK(shard.mutex);
            if (auto it{shard.map.find(outpoint)}; it != shard.map.end()) return SeenCoin(*it);
            settles = shard.settles;
        }
        // A miss: read the base with the shard unlocked, then re-take the shard and insert unless another
        // thread brought the entry in meanwhile (in which case its state wins, whatever it is).
        std::optional<Coin> coin{base->GetCoin(outpoint)};
        LOCK(shard.mutex);
        // A write-out settled entries of the shard meanwhile: the coin may have been spent, written as an
        // erase and dropped from the tier since the miss, with the base read before the erase. Look again.
        if (shard.settles != settles) continue;
        auto it{shard.map.find(outpoint)};
        if (it != shard.map.end()) return SeenCoin(*it);
        if (!coin) return std::nullopt;
        Assert(!coin->IsSpent());
        it = shard.map.try_emplace(outpoint).first;
        Refile(shard, it, /*inserted=*/true, static_cast<int>(coin->nHeight), [&](StoredCoin& stored) {
            stored = *coin;
            return Event::BaseCopy;
        });
        return coin;
    }
}

std::optional<Coin> CoinsStore::PeekCoin(const COutPoint& outpoint) const
{
    Shard& shard{ShardFor(outpoint)};
    {
        LOCK(shard.mutex);
        if (auto it{shard.map.find(outpoint)}; it != shard.map.end()) return SeenCoin(*it);
    }
    return base->PeekCoin(outpoint);
}

bool CoinsStore::HaveCoin(const COutPoint& outpoint) const
{
    return CoinsStore::GetCoin(outpoint).has_value();
}

bool CoinsStore::HaveCoinInCache(const COutPoint& outpoint) const
{
    Shard& shard{ShardFor(outpoint)};
    LOCK(shard.mutex);
    const auto it{shard.map.find(outpoint)};
    return it != shard.map.end() && !SpentEntry(it->second);
}

static const Coin STORE_EMPTY_COIN;

const Coin& CoinsStore::AccessCoin(const COutPoint& outpoint) const
{
    // A copy, good until the thread's next call: a reference into a shard would not do (see the class).
    std::optional<Coin> coin{CoinsStore::GetCoin(outpoint)};
    if (!coin) return STORE_EMPTY_COIN;
    // The thread's own copy: the cache's interface returns a reference.
    static thread_local Coin t_coin; // NOLINT(bitcoin-nontrivial-threadlocal)
    t_coin = std::move(*coin);
    return t_coin;
}

uint256 CoinsStore::GetBestBlock() const
{
    if (m_tier_block_hash.IsNull()) m_tier_block_hash = base->GetBestBlock();
    return m_tier_block_hash;
}

void CoinsStore::SetBestBlock(const uint256& block_hash)
{
    m_tier_block_hash = block_hash;
}

// ---------------------------------------------------------------------------------------------------------
// Changes

template <typename Assign>
void CoinsStore::Refile(Shard& shard, Map::iterator it, bool inserted, int made, Assign assign) const
{
    AssertLockHeld(shard.mutex);
    const State from{StateOf(it->second)};
    if (!inserted) {
        Detach(shard, *it);
        SubUsage(shard, CoinUsage(it->second));
        // An entry in a spent cell moves into a cell, for a coin to be written into it.
        if (it->second.spent_cell) {
            it = shard.map.grow(it);
            AddUsage(shard, Map::SPENT_SAVING);
        }
    } else {
        Resized(shard);
    }
    Entry& entry{it->second};
    Transit(entry, from, assign(Stored(entry)));
    Assert(made >= 0 && made < MAX_COIN_HEIGHT);
    entry.height = static_cast<uint32_t>(made);
    // As the entry holds the coin: a script a Coin keeps inline may be on the heap here, and the reverse.
    AddUsage(shard, Stored(entry).DynamicMemoryUsage());
    Attach(shard, *it);
}

void CoinsStore::AddCoin(const COutPoint& outpoint, Coin&& coin, bool possible_overwrite)
{
    // As for a commit (ApplyConfirmed()): nothing changes the tier while a run is in flight.
    Assert(!m_run_in_flight);
    assert(!coin.IsSpent());
    if (coin.out.scriptPubKey.IsUnspendable()) return;
    Shard& shard{ShardFor(outpoint)};
    LOCK(shard.mutex);
    const auto [it, inserted]{shard.map.try_emplace(outpoint)};
    if (!possible_overwrite && !SpentEntry(it->second)) {
        throw std::logic_error("Attempted to overwrite an unspent coin (when possible_overwrite is false)");
    }
    CreateLocked(shard, it, inserted, std::move(coin), /*script=*/nullptr, possible_overwrite);
}

void CoinsStore::EmplaceCoinInternalDANGER(const COutPoint& outpoint, Coin&& coin)
{
    // As for a commit (ApplyConfirmed()): nothing changes the tier while a run is in flight.
    Assert(!m_run_in_flight);
    Shard& shard{ShardFor(outpoint)};
    LOCK(shard.mutex);
    auto [it, inserted]{shard.map.try_emplace(outpoint)};
    if (!inserted) return;
    Refile(shard, it, inserted, static_cast<int>(coin.nHeight), [&](StoredCoin& stored) {
        stored = coin;
        return stored.IsSpent() ? Event::ConfirmedSpend : Event::ConfirmedWrite;
    });
}

//! Whether the coin made at `height`, in a coinbase or not, is the one a block validated its spend against.
//! Two coins of an outpoint are told apart by where they were made: the outputs of a transaction made twice
//! are the same.
static bool IsCoin(uint32_t height, bool coinbase, const Coin& known)
{
    return height == known.nHeight && coinbase == known.fCoinBase;
}

void CoinsStore::SpendLocked(Shard& shard, Map::iterator it, Coin* moveto)
{
    AssertLockHeld(shard.mutex);
    Entry& entry{it->second};
    const State from{StateOf(entry)};
    Detach(shard, *it);
    SubUsage(shard, CoinUsage(entry));
    if (moveto) *moveto = entry.spent_cell ? Coin{} : CoinOf(*it);
    if (entry.fresh) {
        // Never written: the database has nothing to erase.
        EraseDetached(shard, it);
        return;
    }
    if (!entry.spent_cell) Stored(entry).Clear();
    Transit(entry, from, Event::ConfirmedSpend);
    // The entry stays, spent (an erase the database is owed): it moves into a spent cell where that saves
    // memory, unless a run holds a pointer to it.
    if (!entry.spent_cell && !entry.collected && shard.map.ShrinkSaves()) {
        it = shard.map.shrink(it);
        SubUsage(shard, Map::SPENT_SAVING);
    }
    Attach(shard, *it);
}

void CoinsStore::CreateLocked(Shard& shard, Map::iterator it, bool inserted, Coin&& coin, const CScript* script, bool possible_overwrite)
{
    AssertLockHeld(shard.mutex);
    Assert(inserted || SpentEntry(it->second) || possible_overwrite);
    // A spent entry that is dirty records a spentness not yet in the database; re-adding the coin must
    // not make it fresh, or a later spend would drop the entry and the database would keep the coin.
    // A new entry, or a spent entry already written, can be fresh. (See CCoinsViewCache::AddCoin.)
    const bool fresh{!possible_overwrite && !it->second.dirty};
    Refile(shard, it, inserted, static_cast<int>(coin.nHeight), [&](StoredCoin& stored) {
        if (script) {
            stored.AssignOutput(coin.out.nValue, coin.fCoinBase, *script);
        } else {
            stored = coin;
        }
        return fresh ? Event::ConfirmedNew : Event::ConfirmedWrite;
    });
}

uint32_t CoinsStore::ApplyConfirmed(std::vector<Change>&& changes, ConfirmedReport* report, const std::function<const Coin*(const COutPoint&)>& base_coin)
{
    // No run is in flight: a run writes the tier as of its head, and a change made beside it would be written
    // under a head that does not have it. The chainstate lands a run before it commits (SettleWriteOut()).
    Assert(!m_run_in_flight);
    std::erase_if(changes, [](const Change& change) { return !change.coin->IsSpent() && (change.script ? *change.script : change.coin->out.scriptPubKey).IsUnspendable(); });
    if (changes.empty()) return 0;
    uint32_t conflicts{0};
    const auto conflict{[&](const COutPoint* outpoint) {
        ++conflicts;
        if (report) report->conflicted.push_back(outpoint);
    }};
    std::vector<const Change*> misses;
    const auto change_key{[&](size_t i) -> const COutPoint& { return *changes[i].outpoint; }};
    VisitShards(changes.size(), change_key, [&](Shard& shard, std::span<const uint32_t> items, std::span<const uint64_t> hashes) {
        shard.AssertHeld();
        for (const uint32_t i : items) {
            const Change& change{changes[i]};
            const COutPoint& outpoint{*change.outpoint};
            if (change.coin->IsSpent()) {
                const auto it{shard.map.find(outpoint, hashes[i])};
                if (it == shard.map.end()) {
                    misses.push_back(&change);
                } else if (SpentEntry(it->second) || (change.known_coin && !IsCoin(it->second.height, Stored(it->second).fCoinBase, *change.coin))) {
                    conflict(change.outpoint);
                } else {
                    SpendLocked(shard, it);
                }
                continue;
            }
            // A new entry is spent: only a coin the tier held already can be in the create's way.
            const auto [it, inserted]{shard.map.try_emplace(outpoint, hashes[i])};
            const bool over{!SpentEntry(it->second)};
            if (over && !change.possible_overwrite) {
                conflict(change.outpoint);
                continue;
            }
            if (over && report) report->overwritten.emplace_back(change.outpoint, CoinOf(*it));
            if (inserted && change.possible_overwrite && report) report->unread.push_back(change.outpoint);
            CreateLocked(shard, it, inserted, std::move(*change.coin), change.script, change.possible_overwrite);
        }
    });
    // Coins the tier no longer holds (dropped since the block read them): from the base, then spent.
    for (const Change* change : misses) {
        const Coin* const given{base_coin ? base_coin(*change->outpoint) : nullptr};
        const std::optional<Coin> coin{given ? std::optional<Coin>{*given} : CoinsStore::GetCoin(*change->outpoint)};
        if (!coin || (change->known_coin && !IsCoin(coin->nHeight, coin->fCoinBase, *change->coin))) {
            conflict(change->outpoint);
            continue;
        }
        Shard& shard{ShardFor(*change->outpoint)};
        LOCK(shard.mutex);
        // The entry may have been dropped again since the lookup brought it in (DropClean()): the database's
        // coin is put back first, as the lookup did.
        auto [it, inserted]{shard.map.try_emplace(*change->outpoint)};
        if (inserted) {
            Refile(shard, it, inserted, static_cast<int>(coin->nHeight), [&](StoredCoin& stored) {
                stored = *coin;
                return Event::BaseCopy;
            });
        }
        if (SpentEntry(it->second)) {
            conflict(change->outpoint);
            continue;
        }
        SpendLocked(shard, it);
    }
    return conflicts;
}

bool CoinsStore::SpendCoin(const COutPoint& outpoint, Coin* moveto)
{
    // As CCoinsViewCache::SpendCoin: an entry that is present is "spent" whether or not it still holds a
    // coin, so that a caller spending an already spent entry gets the same answer from both.
    // As for a commit (ApplyConfirmed()): nothing changes the tier while a run is in flight.
    Assert(!m_run_in_flight);
    Shard& shard{ShardFor(outpoint)};
    for (bool brought{false};; brought = true) {
        {
            LOCK(shard.mutex);
            if (auto it{shard.map.find(outpoint)}; it != shard.map.end()) {
                SpendLocked(shard, it, moveto);
                return true;
            }
        }
        // Not in the tier: bring the coin in from the base, then spend it; nothing to spend if the base lacks it.
        if (brought || !CoinsStore::GetCoin(outpoint)) return false;
    }
}

void CoinsStore::Uncache(const COutPoint& outpoint)
{
    Shard& shard{ShardFor(outpoint)};
    LOCK(shard.mutex);
    auto it{shard.map.find(outpoint)};
    if (it == shard.map.end() || it->second.dirty) return;
    const StoredCoin& coin{Stored(it->second)};
    TraceUncache(outpoint, it->second.height, coin.Amount(), coin.fCoinBase);
    EraseEntry(shard, it);
}

void CoinsStore::BatchWrite(CoinsViewCacheCursor& cursor, const uint256& block_hash)
{
    // As for a commit (ApplyConfirmed()): a disconnected block's changes never meet a run in flight.
    Assert(!m_run_in_flight);
    for (auto it{cursor.Begin()}; it != cursor.End(); it = cursor.NextAndMaybeErase(*it)) {
        if (!it->second.IsDirty()) continue;
        const COutPoint& outpoint{it->first};
        Shard& shard{ShardFor(outpoint)};
        LOCK(shard.mutex);
        auto [ours, inserted]{shard.map.try_emplace(outpoint)};
        if (!inserted && it->second.IsFresh() && !SpentEntry(ours->second)) {
            throw std::logic_error("FRESH flag misapplied to coin that exists in parent cache");
        }
        if (it->second.coin.IsSpent()) {
            if (inserted) Resized(shard);
            if (inserted && it->second.IsFresh()) {
                // Created and spent inside the child: nothing to record.
                EraseDetached(shard, ours);
            } else {
                // A fresh entry, never written, is dropped.
                SpendLocked(shard, ours);
            }
            continue;
        }
        Refile(shard, ours, inserted, static_cast<int>(it->second.coin.nHeight), [&](StoredCoin& stored) {
            stored = it->second.coin;
            // Not made fresh over an entry: it may be in the database already (see CCoinsViewCache::BatchWrite).
            return !inserted ? Event::BatchOverwrite : it->second.IsFresh() ? Event::ConfirmedNew : Event::ConfirmedWrite;
        });
    }
    SetBestBlock(block_hash);
}

template <typename Key, typename Work>
void CoinsStore::VisitShards(size_t count, Key key, Work work) const
{
    std::vector<uint32_t> shard_of;
    std::vector<uint64_t> hashes;
    shard_of.reserve(count);
    hashes.reserve(count);
    for (size_t i{0}; i < count; ++i) {
        const COutPoint& outpoint{key(i)};
        shard_of.push_back(ShardIndex(outpoint));
        hashes.push_back(m_key_hasher(outpoint));
    }
    const size_t shards{m_shards.size()};
    // A counting sort of the items by shard: shard s has the items order[starts[s]] to order[starts[s + 1]].
    std::vector<uint32_t> starts(shards + 1, 0);
    for (const uint32_t s : shard_of) ++starts[s + 1];
    for (size_t s{0}; s < shards; ++s) starts[s + 1] += starts[s];
    std::vector<uint32_t> order(shard_of.size());
    {
        std::vector<uint32_t> next(starts.begin(), starts.end() - 1);
        for (uint32_t i{0}; i < shard_of.size(); ++i) order[next[shard_of[i]]++] = i;
    }
    const auto items{[&](size_t s) { return std::span<const uint32_t>{order}.subspan(starts[s], starts[s + 1] - starts[s]); }};
    std::vector<uint32_t> busy;
    for (size_t s{0}; s < shards; ++s) {
        if (starts[s] == starts[s + 1]) continue;
        Shard& shard{m_shards[s]};
        TRY_LOCK(shard.mutex, lock);
        if (!lock) {
            busy.push_back(s);
            continue;
        }
        shard.map.PrefetchAll(hashes, items(s));
        work(shard, items(s), std::span<const uint64_t>{hashes});
    }
    for (const uint32_t b : busy) {
        Shard& shard{m_shards[b]};
        LOCK(shard.mutex);
        shard.map.PrefetchAll(hashes, items(b));
        work(shard, items(b), std::span<const uint64_t>{hashes});
    }
}

void CoinsStore::MayHave(std::span<const COutPoint> outpoints, std::vector<uint8_t>& may) const
{
    may.assign(outpoints.size(), 0);
    const auto outpoint_key{[&](size_t i) -> const COutPoint& { return outpoints[i]; }};
    VisitShards(outpoints.size(), outpoint_key, [&](Shard& shard, std::span<const uint32_t> items, std::span<const uint64_t> hashes) {
        shard.AssertHeld();
        for (const uint32_t i : items) {
            if (shard.map.find(outpoints[i], hashes[i]) != shard.map.end()) may[i] = 1;
        }
    });
    // With no shard held, as GetCoin() reads the base. A coin the base has may have been spent since: the
    // caller asks again, one by one.
    for (size_t i{0}; i < outpoints.size(); ++i) {
        if (!may[i] && base->HaveCoin(outpoints[i])) may[i] = 1;
    }
}

// ---------------------------------------------------------------------------------------------------------
// Sizes and the write-out

unsigned int CoinsStore::GetCacheSize() const
{
    return static_cast<unsigned int>(SumTotals(&Totals::entries));
}

size_t CoinsStore::GetDirtyCount() const noexcept
{
    return SumTotals(&Totals::dirty);
}

size_t CoinsStore::DynamicMemoryUsage() const
{
    // The maps' nodes at their size (NODE_BYTES) and bucket arrays, and the coins: summed as they change
    // (Totals), since the connector asks for every block it publishes and must neither queue behind an
    // applier holding a shard nor read every shard.
    return SumTotals(&Totals::bytes);
}

void CoinsStore::DropClean()
{
    for (Shard& shard : m_shards) {
        LOCK(shard.mutex);
        for (Map::iterator it{shard.map.begin()}; it != shard.map.end();) {
            const Map::iterator entry{it};
            ++it;
            if (!entry->second.dirty) EraseEntry(shard, entry);
        }
    }
}

std::unique_ptr<CoinsStore::WriteOutRun> CoinsStore::BeginWriteOut(const uint256& new_head)
{
    // After a run or flush that failed nothing is written (FlushFailed()), whoever starts the run.
    if (m_flush_failed) throw std::runtime_error{"the coins are not written: an earlier flush failed"};
    Assert(!m_run_in_flight);
    auto run{std::make_unique<WriteOutRun>()};
    run->new_head = new_head;
    run->old_head = m_written_head;
    m_run_in_flight = true;
    return run;
}

//! About what a change adds to a database batch: the key and the framing, and for a coin its height, its
//! amount and its script. Within a few percent for the common scripts and seldom below, so that a chunk
//! collected up to the batch size is one batch.
static uint64_t BatchBytes(const CoinWrite& write)
{
    return write.coin ? 45 + write.coin->out.scriptPubKey.size() : 38;
}

//! Buffers of SortWrites(), kept between calls.
struct WriteSorter {
    std::vector<std::pair<uint64_t, uint32_t>> order;
    std::vector<CoinWrite> sorted;
};

/**
 * Put the changes from `from` on in the order of the database's keys, descending: by the leading bytes
 * of the txid and, where they are equal, by the outpoint (the order of the keys, but among the outputs
 * past the 16511th of one transaction, whose index is a byte longer in the key). The database finds the
 * place of a key next to the last one it took faster than the place of a key anywhere, and a batch it
 * cuts at its batch size (CCoinsViewDB::WriteRun()) is then cut along its keys.
 */
static void SortWrites(std::vector<CoinWrite>& writes, size_t from, WriteSorter& sorter)
{
    const size_t count{writes.size() - from};
    if (count < 2) return;
    sorter.order.clear();
    sorter.order.reserve(count);
    for (size_t i{0}; i < count; ++i) {
        sorter.order.emplace_back(ReadBE64(writes[from + i].outpoint.hash.ToUint256().data()), static_cast<uint32_t>(i));
    }
    std::sort(sorter.order.begin(), sorter.order.end(), [&](const auto& a, const auto& b) {
        if (a.first != b.first) return a.first > b.first;
        return writes[from + b.second].outpoint < writes[from + a.second].outpoint;
    });
    sorter.sorted.reserve(count);
    for (const auto& [prefix, i] : sorter.order) sorter.sorted.push_back(std::move(writes[from + i]));
    std::move(sorter.sorted.begin(), sorter.sorted.end(), writes.begin() + from);
    sorter.sorted.clear();
}

void CoinsStore::CollectChunk(Shard& shard, WriteOutRun& run, uint64_t limit, uint64_t& size, std::vector<CoinWrite>& writes, std::vector<Node*>& nodes) const
{
    AssertLockHeld(shard.mutex);
    // A walk of the whole map. A chunk is written and settled before the shard is walked again, so a walk
    // that starts over finds what it took clean or gone.
    if (shard.dirty_count == 0) return;
    for (Map::iterator it{shard.map.begin()}; it != shard.map.end(); ++it) {
        shard.map.PrefetchAhead(it.bucket());
        Node* node{&*it};
        Entry& entry{node->second};
        if (!entry.dirty || entry.collected) continue;
        if (size >= limit) return;
        writes.push_back({node->first, SpentEntry(entry) ? std::nullopt : std::make_optional(CoinOf(*node))});
        nodes.push_back(node);
        size += BatchBytes(writes.back());
        ++run.count;
        run.bytes += static_cast<size_t>(DirtyBytes(entry));
        // Not fresh from here on (StreamWriteOut()).
        Transit(entry, Event::RunCollects);
    }
}

void CoinsStore::SettleNode(Shard& shard, Node& node) const
{
    AssertLockHeld(shard.mutex);
    Entry& entry{node.second};
    if (!entry.collected) return; // Changed since: stays dirty with its new change.
    Detach(shard, node);
    // Clean, and what the database holds is anyone's.
    Transit(entry, Event::RunLands);
    if (SpentEntry(entry)) {
        // The erase is in the database; the entry has nothing left to say.
        EraseEntry(shard, shard.map.find(node.first));
        return;
    }
    Attach(shard, node);
}

void CoinsStore::StreamWriteOut(WriteOutRun& run, uint64_t batch_bytes)
{
    // How far ahead of the settle the next nodes are asked for.
    static constexpr size_t SETTLE_AHEAD{8};
    // At least one change to a chunk, whatever the limit.
    const uint64_t limit{std::max<uint64_t>(batch_bytes, 1)};
    uint64_t size{0};
    std::vector<CoinWrite> writes;
    std::vector<Node*> nodes;
    // The shards the chunk took entries from, each with the offset of its first node. A chunk fills across
    // shards, so that a small run is a few database batches and not one for every shard.
    std::vector<std::pair<Shard*, size_t>> spans;
    WriteSorter sorter;
    const auto write_chunk{[&] {
        if (writes.empty()) return;
        // Nothing below goes by a write's place: the nodes are settled by their own list.
        SortWrites(writes, 0, sorter);
        // Under the run's two heads (BeginWriteOut()).
        base->WriteRun(writes, run.new_head, run.old_head, /*final=*/false);
        for (size_t i{0}; i < spans.size(); ++i) {
            Shard& shard{*spans[i].first};
            const size_t end{i + 1 < spans.size() ? spans[i + 1].second : nodes.size()};
            LOCK(shard.mutex);
            for (size_t n{spans[i].second}; n < end; ++n) {
                if (n + SETTLE_AHEAD < end) Map::PrefetchNode(nodes[n + SETTLE_AHEAD]);
                SettleNode(shard, *nodes[n]);
            }
            ++shard.settles;
        }
        writes.clear();
        nodes.clear();
        spans.clear();
        size = 0;
    }};
    // From the highest shard down, for the reason given in Flush().
    for (size_t n{m_shards.size()}; n > 0; --n) {
        const size_t index{n - 1};
        Shard& shard{m_shards[index]};
        while (true) {
            const size_t before{nodes.size()};
            WITH_LOCK(shard.mutex, CollectChunk(shard, run, limit, size, writes, nodes));
            if (nodes.size() > before) spans.emplace_back(&shard, before);
            // Below the limit the shard has nothing more for this run, and the chunk goes on to the next.
            if (size < limit) break;
            write_chunk();
        }
    }
    write_chunk();
    // Every change is in the database: consistent with the run's head again.
    base->WriteRun({}, run.new_head, run.old_head, /*final=*/true);
}

void CoinsStore::CommitWriteOut(const WriteOutRun& run)
{
    Assert(m_run_in_flight);
    m_written_head = run.new_head;
    m_run_in_flight = false;
}

void CoinsStore::AbandonWriteOut()
{
    m_run_in_flight = false;
    // Nothing may close the run's marker: no run and no flush follows, and the next start replays from the
    // old head.
    m_flush_failed = true;
}

//! What the workers of a flush share.
struct CoinsStore::Wipe {
    const uint256 best;
    const uint256 old_head;
    //! The size of a batch.
    const uint64_t limit;
    //! A worker's write failed: the others take no further shard.
    std::atomic<bool> failed{false};
};

//! The most workers a flush has. The database takes one batch at a time: these keep it busy, and more
//! would wait for it.
static constexpr size_t MAX_WIPE_WORKERS{4};

//! A worker of a flush: its shards, the batch it is filling, and the shards whose changes are in it.
struct CoinsStore::WipeWorker {
    //! The worker's shards, [begin, end), which it takes from the highest down.
    size_t begin{0};
    size_t end{0};
    //! Called once, when the worker's first batch is in the database.
    std::function<void()> after_first_batch;
    //! The batch: shard after shard from the highest down, each in the descending order of the keys.
    std::vector<CoinWrite> writes;
    WriteSorter sorter;
    //! What `writes` comes to as a database batch (BatchBytes()).
    uint64_t size{0};
    //! Shards the worker has emptied, locked until the batch with the last of their changes has landed.
    std::vector<Shard*> held;
    std::exception_ptr error;
};

void CoinsStore::WriteWipeBatch(const Wipe& wipe, WipeWorker& worker)
{
    if (!worker.writes.empty()) {
        // Under the flush's two heads, as a run's chunk (BeginWriteOut()).
        base->WriteRun(worker.writes, wipe.best, wipe.old_head, /*final=*/false);
        worker.writes.clear();
        worker.size = 0;
        if (worker.after_first_batch) std::exchange(worker.after_first_batch, nullptr)();
    }
    for (Shard* shard : worker.held) shard->mutex.unlock();
    worker.held.clear();
}

uint64_t CoinsStore::WipeShard(Shard& shard, WipeWorker& worker)
{
    AssertLockHeld(shard.mutex);
    MyTotals().dirty.fetch_sub(static_cast<int64_t>(shard.dirty_count), std::memory_order_relaxed);
    shard.dirty_count = 0;
    uint64_t added{0};
    // Where the shard's changes begin in the batch.
    const size_t from{worker.writes.size()};
    for (auto it{shard.map.begin()}; it != shard.map.end();) {
        Entry& entry{it->second};
        if (entry.dirty) {
            worker.writes.push_back({it->first, SpentEntry(entry) ? std::nullopt : std::make_optional(CoinOf(*it))});
            added += BatchBytes(worker.writes.back());
        }
        // As EraseEntry().
        SubUsage(shard, CoinUsage(entry));
        // Resized() below takes a whole cell off for each entry; a spent cell was counted as less.
        if (entry.spent_cell) AddUsage(shard, Map::SPENT_SAVING);
        it = shard.map.erase(it);
    }
    // The map hands its entries out in the order of their hashes, and no batch ends during the walk for
    // that reason: what the walk has passed at any point is spread over the shard's whole range of keys,
    // and so is the rest, and two batches with a part each would cover the same range.
    SortWrites(worker.writes, from, worker.sorter);
    shard.map.rehash(0);
    Resized(shard);
    ++shard.settles;
    worker.size += added;
    return added;
}

//! The most shards a flush's worker keeps locked for one batch. Shards with few changes would otherwise
//! all end up in one batch, and ThreadSanitizer's deadlock detector follows no more than 64 mutexes held
//! by a thread. A batch that ends for this reason is whole shards like any other.
static constexpr size_t MAX_BATCH_SHARDS{32};

void CoinsStore::RunWipeWorker(Wipe& wipe, WipeWorker& worker)
{
    Shard* walked{nullptr};
    try {
        for (size_t n{worker.end}; n > worker.begin && !wipe.failed.load(std::memory_order_relaxed); --n) {
            const size_t index{n - 1};
            if (worker.held.size() >= MAX_BATCH_SHARDS) WriteWipeBatch(wipe, worker);
            Shard& shard{m_shards[index]};
            // The shard stays locked beyond its walk, among the others the batch took changes from, and
            // they are unlocked together and not in the reverse order: the lock order checks know of the
            // shard for its walk only.
            EnterCritical("shard.mutex", __FILE__, __LINE__, static_cast<Mutex::unique_lock::mutex_type*>(&shard.mutex));
            shard.mutex.lock();
            walked = &shard;
            const uint64_t added{WipeShard(shard, worker)};
            walked = nullptr;
            LeaveCritical();
            worker.held.push_back(&shard);
            // A batch ends between two shards when it is full, or when the next shard, taken to be as
            // large as this one, would not fit. A shard larger than a batch is a batch of its own, which
            // the database cuts at its batch size along the keys (CCoinsViewDB::WriteRun()).
            if (worker.size >= wipe.limit || worker.size + added > wipe.limit) WriteWipeBatch(wipe, worker);
        }
        WriteWipeBatch(wipe, worker);
    } catch (const std::runtime_error&) {
        // The base's write failed. Flush() throws it on once every worker is through.
        worker.error = std::current_exception();
        wipe.failed.store(true, std::memory_order_relaxed);
        if (walked) {
            LeaveCritical();
            walked->mutex.unlock();
        }
        for (Shard* shard : worker.held) shard->mutex.unlock();
        worker.held.clear();
    }
}

void CoinsStore::Flush(bool /*reallocate_cache*/)
{
    // One pass: a shard's changes are written as its entries are taken out of it. A shard stays locked until
    // the batch with the last of its changes is in the database: a reader of the shard (a block's validation,
    // when the flush is forced on a running node) waits for the write rather than finding a coin in neither
    // place. Every call of WriteRun() names the same two heads, and a last one closes the marker.
    //
    // The batches are ranges of the database's keys that do not overlap (SetBaseWrites()). The shards are
    // taken from the highest down, because the database's marker goes out with the first batch and its
    // head-blocks key sorts above every coin's: that batch then covers the top of the range, not all of
    // it. The marker's other keys are in that first batch and in the last, tiny one that closes it, and in
    // none between (CCoinsViewDB::WriteRun()). With several workers each has a range of neighbouring
    // shards of its own, and all but the one with the highest range start once its first batch, the
    // marker's, is in the database.
    const uint256 best{GetBestBlock()};
    // See below: the shutdown's flush after one that failed fails as well, and writes nothing.
    if (m_flush_failed) throw std::runtime_error{"the coins are not written: an earlier flush failed"};
    Assert(!m_run_in_flight);
    m_run_in_flight = true;
    Wipe wipe{.best = best, .old_head = m_written_head, .limit = std::max<uint64_t>(m_batch_bytes, 1)};
    // A worker for every two batches there may be, so that each has batches to take turns with, and no
    // more than there are cores: a change is 38 bytes of a batch at least. A flush of a few batches, a
    // small cache's, has one.
    const uint64_t cores{std::max(1U, std::thread::hardware_concurrency())};
    const uint64_t wanted{m_base_concurrent ? GetDirtyCount() * uint64_t{38} / wipe.limit / 2 : 1};
    std::vector<WipeWorker> workers(std::clamp<uint64_t>(wanted, 1, std::min<uint64_t>({MAX_WIPE_WORKERS, cores, m_shards.size()})));
    for (size_t i{0}; i < workers.size(); ++i) {
        workers[i].begin = m_shards.size() * i / workers.size();
        workers[i].end = m_shards.size() * (i + 1) / workers.size();
    }
    // noexcept: tasks of the pool write into `wipe` and `workers` until they are waited for below, so nothing may
    // leave this scope early. A failed write is the worker's error (RunWipeWorker()); anything else, a failed
    // allocation, terminates.
    [&]() noexcept {
        // The worker of the highest range runs here, and hands the others to the helpers' pool once its first
        // batch is in. A range is written by whoever claims it first: a task of the pool, or this thread once
        // its own range is done. This thread may hold cs_main, and the pool's workers may be busy with tasks
        // waiting for it, so it never waits for a task that has not started: it takes the ranges no task has
        // claimed, and waits only for those a task is writing. A task that comes up once its range is taken
        // returns at once; what it shares with the flush outlives the call.
        struct Helpers {
            Mutex mutex;
            std::condition_variable cv;
            std::vector<bool> claimed GUARDED_BY(mutex);
            size_t running GUARDED_BY(mutex){0};
        };
        const auto helpers{std::make_shared<Helpers>()};
        WITH_LOCK(helpers->mutex, helpers->claimed.assign(workers.size(), false));
        WipeWorker& first{workers.back()};
        if (workers.size() > 1 && m_flush_helpers) {
            first.after_first_batch = [&] {
                for (size_t i{0}; i + 1 < workers.size(); ++i) {
                    // noexcept: a failed write is the worker's error; anything else terminates rather than
                    // leave the flush waiting for the range.
                    auto task{[this, helpers, i, &wipe, &workers]() noexcept {
                        {
                            LOCK(helpers->mutex);
                            if (helpers->claimed[i]) return;
                            helpers->claimed[i] = true;
                            ++helpers->running;
                        }
                        WAITED_FOR_UNDER_LOCK("a flush helper"); // a forced flush waits with cs_main held
                        RunWipeWorker(wipe, workers[i]);
                        LOCK(helpers->mutex);
                        --helpers->running;
                        helpers->cv.notify_all();
                    }};
                    // A pool that takes no task leaves the ranges to this thread.
                    if (!m_flush_helpers->Submit(std::move(task), /*front=*/true)) break;
                }
            };
        }
        RunWipeWorker(wipe, first);
        // The ranges no task has claimed (all of them where the highest range had nothing to write), one after
        // the other, from the highest down.
        for (size_t n{workers.size() - 1}; n > 0; --n) {
            const size_t i{n - 1};
            {
                LOCK(helpers->mutex);
                if (helpers->claimed[i]) continue;
                helpers->claimed[i] = true;
            }
            RunWipeWorker(wipe, workers[i]);
        }
        WAIT_LOCK(helpers->mutex, lock);
        helpers->cv.wait(lock, [&]() EXCLUSIVE_LOCKS_REQUIRED(helpers->mutex) { return helpers->running == 0; });
    }();
    for (const WipeWorker& worker : workers) {
        if (!worker.error) continue;
        // The changes of the batch that failed are gone from memory and not in the database, which is
        // left under the marker of a run that did not end: the next start replays from the old head.
        // Nothing may close that marker. The run stays in flight for that reason, so that no write-out
        // run is started, and a later flush throws.
        m_flush_failed = true;
        std::rethrow_exception(worker.error);
    }
    try {
        // Every shard's changes are in the database: consistent with the best block again.
        base->WriteRun({}, best, wipe.old_head, /*final=*/true);
    } catch (const std::runtime_error&) {
        // As a worker's failure above: the marker stays open, and nothing writes again.
        m_flush_failed = true;
        throw;
    }
    m_written_head = best;
    m_run_in_flight = false;
}

void CoinsStore::Sync()
{
    // As Flush(): after a flush or run that failed nothing is written, so that the database stays under the
    // marker of the failed one and the next start replays from its old head.
    if (m_flush_failed) throw std::runtime_error{"the coins are not written: an earlier flush failed"};
    auto run{BeginWriteOut(/*new_head=*/GetBestBlock())};
    try {
        StreamWriteOut(*run, m_batch_bytes);
    } catch (const std::runtime_error&) {
        AbandonWriteOut();
        throw;
    }
    CommitWriteOut(*run);
}

void CoinsStore::Reset() noexcept
{
    // The tier is never reset; a CCoinsViewCache child is. Nothing to do.
}

void CoinsStore::SanityCheck() const
{
    size_t total_bytes{0};
    size_t total_entries{0};
    size_t total_dirty{0};
    for (const Shard& shard : m_shards) {
        LOCK(shard.mutex);
        size_t usage{0};
        size_t dirty{0};
        size_t spent_cells{0};
        for (const auto& [outpoint, entry] : shard.map) {
            usage += CoinUsage(entry);
            // A spent cell holds a dirty spent entry, which owes the database an erase and nothing else.
            if (entry.spent_cell) {
                ++spent_cells;
                assert(entry.dirty && !entry.fresh);
            }
            if (entry.dirty) ++dirty;
            // The entry is in a state an entry may rest in (coins_entry::IsStored() says which and why).
            assert(coins_entry::IsStored(StateOf(entry)));
            // Each entry is counted as its state calls for.
            assert(!entry.detached);
        }
        assert(dirty == shard.dirty_count);
        assert(shard.map.size() == shard.entries);
        assert(shard.map.bucket_count() == shard.buckets);
        total_bytes += NODE_BYTES * shard.map.size() - Map::SPENT_SAVING * spent_cells + memusage::MallocUsage(Map::BUCKET_BYTES * shard.map.bucket_count()) + usage;
        total_entries += shard.map.size();
        total_dirty += dirty;
    }
    // The totals are the shards' figures summed. (The check is the owner's, made with no change under way.)
    assert(DynamicMemoryUsage() == total_bytes);
    assert(GetCacheSize() == total_entries);
    assert(SumTotals(&Totals::dirty) == total_dirty);
}

// ---------------------------------------------------------------------------------------------------------
// BlockApplyView

BlockApplyView::BlockApplyView(CoinsStore& store, util::NotNullSharedPtr<ThreadPool> thread_pool, bool deterministic)
    : CoinsViewOverlay(&store, std::move(thread_pool), deterministic), m_store{store}
{
}

BlockApplyView::~BlockApplyView()
{
    StopFetching(); // the prefetch workers read the view
}

void CoinsStore::FetchInto(std::span<const COutPoint> outpoints, std::span<const uint32_t> which, std::vector<Coin>& coins, std::vector<uint8_t>& found) const
{
    found.assign(outpoints.size(), 0);
    const auto which_key{[&](size_t k) -> const COutPoint& { return outpoints[which[k]]; }};
    VisitShards(which.size(), which_key, [&](Shard& shard, std::span<const uint32_t> items, std::span<const uint64_t> hashes) {
        shard.AssertHeld();
        for (const uint32_t k : items) {
            const uint32_t w{which[k]};
            const auto it{shard.map.find(outpoints[w], hashes[k])};
            if (it == shard.map.end() || SpentEntry(it->second)) continue;
            coins[w] = CoinOf(*it);
            found[w] = 1;
        }
    });
}

void BlockApplyView::ResolveInputs(const CBlock& block, std::vector<Coin>& coins)
{
    std::vector<COutPoint> outpoints;
    std::vector<uint32_t> positions;
    for (size_t i{1}; i < block.vtx.size(); ++i) {
        for (const CTxIn& in : block.vtx[i]->vin) {
            outpoints.push_back(in.prevout);
            positions.push_back(static_cast<uint32_t>(i));
        }
    }
    coins.assign(outpoints.size(), Coin{});
    std::vector<uint8_t> decided(outpoints.size(), 0);
    if (m_overlay) m_overlay->FindInputs(outpoints, positions, m_height, decided, coins);
    std::vector<uint32_t> rest;
    for (uint32_t i{0}; i < outpoints.size(); ++i) {
        if (!decided[i]) rest.push_back(i);
    }
    std::vector<uint8_t> found;
    m_store.FetchInto(outpoints, rest, coins, found);
    for (const uint32_t i : rest) {
        if (found[i]) continue;
        // A window block's read leaves the coin in the tier, clean (SetKeepBaseReads()).
        std::optional<Coin> coin{m_keep_base_reads ? m_store.GetCoin(outpoints[i]) : m_store.PeekCoin(outpoints[i])};
        if (coin) coins[i] = std::move(*coin);
    }
}

bool BlockApplyView::SpendCoin(const COutPoint& outpoint, Coin* moveto)
{
    Coin local;
    Coin& spent{moveto ? *moveto : local};
    if (!CoinsViewOverlay::SpendCoin(outpoint, &spent)) return false;
    // What the view keeps of a coin the base had is the spend. It keeps with it which coin that was, for
    // the store to compare at the apply (CoinsStore::Change::known_coin).
    if (const auto it{cacheCoins.find(outpoint)}; it != cacheCoins.end()) {
        it->second.coin.nHeight = spent.nHeight;
        it->second.coin.fCoinBase = spent.fCoinBase;
    }
    return true;
}

bool BlockApplyView::HaveAnyOutput(std::span<const CTransactionRef> txs) const
{
    // A block connected alone reads through its prefetch, and a block that is past its first transaction
    // reads its own outputs in the overlay: one by one.
    if (!m_overlay || m_own_limit != 0) return CoinsViewOverlay::HaveAnyOutput(txs);
    std::vector<uint8_t> named;
    m_overlay->NamedIds(txs, m_height, named);
    std::vector<COutPoint> outpoints;
    for (size_t i{0}; i < txs.size(); ++i) {
        const CTransaction& tx{*txs[i]};
        for (uint32_t o{0}; o < tx.vout.size(); ++o) {
            const COutPoint outpoint{tx.GetHash(), o};
            if (named[i]) {
                if (HaveCoin(outpoint)) return true;
            } else if (const auto it{cacheCoins.find(outpoint)}; it != cacheCoins.end()) {
                if (!it->second.coin.IsSpent()) return true;
            } else {
                outpoints.push_back(outpoint);
            }
        }
    }
    // What neither the view nor the window has is the store's.
    std::vector<uint8_t> may;
    m_store.MayHave(outpoints, may);
    for (size_t i{0}; i < outpoints.size(); ++i) {
        if (may[i] && HaveCoin(outpoints[i])) return true;
    }
    return false;
}

void BlockApplyView::CommitAlone(const CBlock& block, const CBlockUndo& undo)
{
    std::vector<CoinsStore::Change> changes;
    changes.reserve(m_dirty_count);
    const uint32_t own_height{static_cast<uint32_t>(m_height)};
    for (auto& [outpoint, entry] : cacheCoins) {
        if (!entry.IsDirty()) continue;
        // A dirty spent entry is the spend of a coin the base had (a fresh one spent is erased from the view
        // instead); a dirty unspent entry is a create, which overwrote a coin the base had unless fresh.
        // The coin spent is known by its height (SpendCoin()), unless it is one the block made itself over
        // a coin of the base: the store then holds what was there before.
        const bool known_coin{entry.coin.IsSpent() && entry.coin.nHeight != own_height};
        // Only a coinbase may overwrite an unspent coin (the chain's two BIP30 duplicates): a transaction
        // that creates over one repeats an earlier transaction whose inputs are spent, and its block is
        // invalid. The rule relies on BIP30 or BIP34 keeping such a block out: with neither
        // (-test=bip30_off on a chain where BIP34 is not active yet) a block that spends an output and
        // makes it again with a repeated transaction is not handled.
        const bool may_overwrite{!entry.IsFresh() && !entry.coin.IsSpent() && entry.coin.IsCoinBase()};
        // The entry itself: the store takes the coin from where it is, and the view is emptied after.
        changes.push_back({.outpoint = &outpoint, .coin = &entry.coin, .possible_overwrite = may_overwrite, .known_coin = known_coin});
    }
    // The coins the block spent, by outpoint, made only once a spend misses the store.
    std::unordered_map<COutPoint, const Coin*, SaltedOutpointHasher> spent;
    const auto base_coin{[&](const COutPoint& outpoint) -> const Coin* {
        if (spent.empty() && undo.vtxundo.size() + 1 == block.vtx.size()) {
            for (size_t i{1}; i < block.vtx.size(); ++i) {
                const CTransaction& tx{*block.vtx[i]};
                const CTxUndo& tx_undo{undo.vtxundo[i - 1]};
                if (tx_undo.vprevout.size() != tx.vin.size()) continue;
                for (size_t j{0}; j < tx.vin.size(); ++j) spent.emplace(tx.vin[j].prevout, &tx_undo.vprevout[j]);
            }
        }
        const auto it{spent.find(outpoint)};
        return it == spent.end() ? nullptr : it->second;
    }};
    // Nothing changes the store beside the block: what it read is what it changes.
    Assert(m_store.ApplyConfirmed(std::move(changes), /*report=*/nullptr, base_coin) == 0);
    // The store has taken the entries' coins: the view is emptied here, as a window block's is, and not by the
    // reset that follows the block's publication.
    ChangesCommitted();
}

void BlockApplyView::ChangesCommitted()
{
    const size_t entries{cacheCoins.size()};
    cacheCoins.clear();
    // The map's pool hands the nodes it took back out in the order they were freed, which after a few
    // blocks is no order: every entry the next block makes, finds or walks here is then somewhere else in
    // memory last touched many blocks ago. A new pool hands them out by address. The map is sized for as
    // many entries again, so that it does not grow step by step in every block.
    ReallocateCache();
    cacheCoins.reserve(entries);
    cachedCoinsUsage = 0;
    m_dirty_count = 0;
}

void BlockApplyView::ConfirmCommitted()
{
    StopFetching(); // the prefetch workers read the view
    m_store.SetBestBlock(GetBestBlock());
    Reset();
}

std::optional<Coin> BlockApplyView::ReadBase(const COutPoint& outpoint) const
{
    // An outpoint an unpublished window block made is the window's to answer.
    if (m_overlay) {
        std::optional<Coin> coin;
        if (m_overlay->FindCoin(outpoint, m_height, m_own_limit, coin)) return coin;
    }
    // A window block's read leaves the coin in the tier, clean (SetKeepBaseReads()).
    return m_keep_base_reads ? m_store.GetCoin(outpoint) : m_store.PeekCoin(outpoint);
}

const Coin* BlockApplyView::InputCoin(const COutPoint& outpoint) const
{
    if (!m_inputs_tx || m_inputs_tx->vin.empty()) return nullptr;
    const std::vector<CTxIn>& vin{m_inputs_tx->vin};
    const auto at{reinterpret_cast<uintptr_t>(&outpoint)};
    const auto first{reinterpret_cast<uintptr_t>(&vin.front().prevout)};
    if (at < first) return nullptr;
    const size_t i{(at - first) / sizeof(CTxIn)};
    if (i >= vin.size() || &vin[i].prevout != &outpoint) return nullptr;
    return &m_inputs_coins[i];
}

const Coin& BlockApplyView::AccessCoin(const COutPoint& outpoint) const
{
    if (const Coin* coin{InputCoin(outpoint)}) return *coin;
    return CoinsViewOverlay::AccessCoin(outpoint);
}

bool BlockApplyView::HaveCoin(const COutPoint& outpoint) const
{
    if (const Coin* coin{InputCoin(outpoint)}) return !coin->IsSpent();
    return CoinsViewOverlay::HaveCoin(outpoint);
}

void BlockApplyView::Reset() noexcept
{
    StopFetching(); // the prefetch workers read the view
    m_inputs_tx = nullptr;
    m_inputs_coins = {};
    m_keep_base_reads = false;
    m_overlay = nullptr;
    m_own_limit = 0;
    m_height = -1;
    CoinsViewOverlay::Reset();
}
