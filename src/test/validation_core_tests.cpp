// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Tests of block validation that need no TestingSetup.

#include <random.h>
#include <uint256.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <latch>
#include <thread>
#include <vector>

BOOST_AUTO_TEST_SUITE(validation_core_tests)

//! The script execution cache is consulted without cs_main while entries are inserted (ValidationCache's mutex):
//! lookups beside inserts, with and without erasing, never find an entry that was never inserted. The keys are
//! random, so that they spread over the cache's buckets, and a probe for an absent key joins the halves of two
//! inserted ones, which a slot torn between them would match. The threads start together.
BOOST_AUTO_TEST_CASE(script_execution_cache_lookups_beside_inserts)
{
    ValidationCache cache{/*script_execution_cache_bytes=*/1 << 20, /*signature_cache_bytes=*/1 << 20};
    FastRandomContext rng{/*fDeterministic=*/true};
    constexpr uint32_t COUNT{20000};
    std::vector<uint256> inserted(COUNT);
    for (uint256& key : inserted) key = rng.rand256();
    std::vector<uint256> absent(COUNT);
    for (uint32_t i{0}; i < COUNT; ++i) {
        std::copy(inserted[i].begin(), inserted[i].begin() + 16, absent[i].begin());
        std::copy(inserted[(i + 1) % COUNT].begin() + 16, inserted[(i + 1) % COUNT].end(), absent[i].begin() + 16);
    }
    std::latch start{3};
    std::atomic<bool> false_hit{false};
    std::thread inserter{[&] {
        start.arrive_and_wait();
        for (const uint256& key : inserted) cache.CacheScriptExecution(key);
    }};
    std::vector<std::thread> readers;
    for (const bool erase : {false, true}) {
        readers.emplace_back([&, erase] {
            start.arrive_and_wait();
            for (int round{0}; round < 4; ++round) {
                for (uint32_t i{0}; i < COUNT; ++i) {
                    (void)cache.ScriptExecutionCached(inserted[i], erase);
                    if (cache.ScriptExecutionCached(absent[i], erase)) false_hit = true;
                }
            }
        });
    }
    inserter.join();
    for (std::thread& reader : readers) reader.join();
    BOOST_CHECK(!false_hit);
}

BOOST_AUTO_TEST_SUITE_END()
