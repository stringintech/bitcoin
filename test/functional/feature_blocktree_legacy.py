#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test a node with the LevelDB block index of an earlier version.

This version does not read it: the node asks for -reindex, which builds a
block tree store and removes the LevelDB files.
"""

import shutil

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal


class BlockTreeLegacyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_previous_releases()

    def setup_network(self):
        self.add_nodes(self.num_nodes, versions=[None, 280200])

    def run_test(self):
        node, legacy_node = self.nodes
        nblocks = 100
        self.start_node(1)
        self.generate(legacy_node, nblocks, sync_fun=self.no_op)
        self.stop_node(1)

        self.log.info("A node with a LevelDB block index refuses to start and asks for -reindex")
        shutil.copytree(legacy_node.chain_path, node.chain_path)
        index_dir = node.blocks_path / "index"
        # Every LevelDB database has a CURRENT file.
        assert (index_dir / "CURRENT").exists()
        with node.assert_debug_log(expected_msgs=["holds the block index database of an earlier version"]):
            node.assert_start_raises_init_error(expected_msg="Please restart with -reindex", match=ErrorMatch.PARTIAL_REGEX)
        assert (index_dir / "CURRENT").exists()

        self.log.info("With -reindex, the node builds a block tree store and removes the LevelDB files")
        self.start_node(0, extra_args=["-reindex"])
        self.wait_until(lambda: node.getblockcount() == nblocks)
        assert not (index_dir / "CURRENT").exists()
        assert list(index_dir.glob("records.*"))
        # The new store loads without -reindex.
        self.restart_node(0)
        assert_equal(node.getblockcount(), nblocks)


if __name__ == '__main__':
    BlockTreeLegacyTest(__file__).main()
