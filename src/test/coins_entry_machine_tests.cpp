// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coins_entry_machine.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <set>
#include <vector>

using namespace coins_entry;

namespace {
std::vector<Event> AllEvents()
{
    std::vector<Event> events;
    for (size_t e{0}; e < EVENT_COUNT; ++e) events.push_back(static_cast<Event>(e));
    return events;
}
} // namespace

BOOST_AUTO_TEST_SUITE(coins_entry_machine_tests)

BOOST_AUTO_TEST_CASE(known_states)
{
    // The states an entry may rest in, written out: a change of IsStored() shows here.
    const std::set<State> stored{
        BASE_COPY,
        DIRTY,
        DIRTY | FRESH,
        DIRTY | COLLECTED,
        DIRTY | SPENT,
        DIRTY | SPENT | COLLECTED,
    };
    for (size_t s{0}; s < 256; ++s) {
        const State state{static_cast<State>(s)};
        BOOST_CHECK_EQUAL(IsStored(state), stored.contains(state));
        BOOST_CHECK_EQUAL(IsKnown(state), stored.contains(state) || state == ABSENT);
    }
}

BOOST_AUTO_TEST_CASE(every_known_state_is_reached)
{
    // No state is allowed that nothing leads to: the set is what the events make of an inserted entry.
    std::array<bool, 256> seen{};
    std::vector<State> todo{ABSENT};
    seen[ABSENT] = true;
    while (!todo.empty()) {
        const State from{todo.back()};
        todo.pop_back();
        const auto add{[&](State to) {
            if (to == REFUSED || seen[to]) return;
            seen[to] = true;
            todo.push_back(to);
        }};
        for (const Event event : AllEvents()) add(Next(from, event));
    }
    for (size_t s{0}; s < 256; ++s) BOOST_CHECK_EQUAL(seen[s], IsKnown(static_cast<State>(s)));
}

BOOST_AUTO_TEST_CASE(insertions)
{
    // An inserted entry takes exactly the events that bring something in.
    const std::set<Event> inserting{Event::BaseCopy, Event::ConfirmedNew, Event::ConfirmedWrite, Event::ConfirmedSpend};
    for (const Event event : AllEvents()) {
        const State to{Next(ABSENT, event)};
        // What clears a bit an inserted entry does not have leaves it as it is: harmless, and not an insertion.
        if (to == ABSENT) continue;
        BOOST_CHECK_EQUAL(to != REFUSED, inserting.contains(event));
    }
    BOOST_CHECK_EQUAL(Next(ABSENT, Event::BaseCopy), BASE_COPY);
    BOOST_CHECK_EQUAL(Next(ABSENT, Event::ConfirmedNew), DIRTY | FRESH);
    BOOST_CHECK_EQUAL(Next(ABSENT, Event::ConfirmedWrite), DIRTY);
    BOOST_CHECK_EQUAL(Next(ABSENT, Event::ConfirmedSpend), DIRTY | SPENT);
    // And only an inserted entry takes those that say the tier held nothing.
    for (size_t s{0}; s < 256; ++s) {
        const State from{static_cast<State>(s)};
        if (from == ABSENT) continue;
        for (const Event event : {Event::BaseCopy, Event::ConfirmedNew}) {
            BOOST_CHECK_EQUAL(Next(from, event), REFUSED);
        }
    }
}

BOOST_AUTO_TEST_CASE(fresh_means_nothing_to_erase)
{
    // A confirmed spend of a fresh entry is no event: the entry is erased, there being no erase to write.
    BOOST_CHECK_EQUAL(Next(DIRTY | FRESH, Event::ConfirmedSpend), REFUSED);
    // A collected entry is not fresh: a spend while the run is under way must produce an erase.
    BOOST_CHECK_EQUAL(Next(DIRTY | FRESH, Event::RunCollects), DIRTY | COLLECTED);
    BOOST_CHECK_EQUAL(Next(DIRTY | COLLECTED, Event::ConfirmedSpend), DIRTY | SPENT);
    // A child's batch over an entry keeps what is known of the database, a plain overwrite does not.
    BOOST_CHECK_EQUAL(Next(DIRTY | FRESH, Event::BatchOverwrite), DIRTY | FRESH);
    BOOST_CHECK_EQUAL(Next(DIRTY | FRESH, Event::ConfirmedWrite), DIRTY);
    // A coin over a spend not yet written is not fresh: the database may hold the coin that was spent.
    BOOST_CHECK_EQUAL(Next(DIRTY | SPENT, Event::ConfirmedNew), REFUSED);
    BOOST_CHECK_EQUAL(Next(DIRTY | SPENT, Event::ConfirmedWrite), DIRTY);
    // An erase that lands leaves nothing, and the entry is erased.
    BOOST_CHECK_EQUAL(Next(DIRTY | SPENT | COLLECTED, Event::RunLands), ABSENT);
}

BOOST_AUTO_TEST_CASE(a_change_withdraws_the_entry_from_its_run)
{
    // Every event clears COLLECTED.
    for (const Event event : AllEvents()) {
        if (event == Event::RunCollects) continue;
        for (size_t s{0}; s < 256; ++s) {
            const State from{static_cast<State>(s)};
            if (!IsKnown(from) || !(from & COLLECTED)) continue;
            const State to{Next(from, event)};
            if (to == REFUSED) continue;
            BOOST_CHECK(!(to & COLLECTED));
        }
    }
    // Only a collected entry lands.
    for (size_t s{0}; s < 256; ++s) {
        const State from{static_cast<State>(s)};
        if (!IsKnown(from)) continue;
        BOOST_CHECK_EQUAL(Next(from, Event::RunLands) != REFUSED, static_cast<bool>(from & COLLECTED));
        if (Next(from, Event::RunLands) != REFUSED) BOOST_CHECK(!(Next(from, Event::RunLands) & DIRTY));
    }
}

BOOST_AUTO_TEST_SUITE_END()
