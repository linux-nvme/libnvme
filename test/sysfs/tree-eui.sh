#!/bin/bash -e
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Regression test for the kernel's space-separated sysfs eui attribute.
#
# The kernel formats the namespace EUI-64 with %8ph, which produces
# space-separated hex bytes, e.g. "ca f2 5b 03 ff 00 00 a0". A namespace
# with such an attribute must still be scanned and must not disappear from
# the topology.

BUILD_DIR=$1
TREE_DUMP=$2
SYSFS_INPUT=$3
EXPECTED_OUTPUT=$4

TEST_NAME="tree-pcie-eui"
TEST_DIR="${BUILD_DIR}/${TEST_NAME}"
ACTUAL_OUTPUT="${TEST_DIR}.out"

for eui in "ca f2 5b 03 ff 00 00 a0" "caf25b03ff0000a0"; do
	rm -rf "${TEST_DIR}"
	mkdir "${TEST_DIR}"
	tar -x -f "${SYSFS_INPUT}" -C "${TEST_DIR}"

	printf '%s\n' "${eui}" \
		> "${TEST_DIR}/sys/devices/pci0214:90/0214:90:00.0/nvme/nvme0/nvme0n1/eui"

	LIBNVME_SYSFS_PATH="${TEST_DIR}" \
	LIBNVME_HOSTNQN=nqn.2014-08.org.nvmexpress:uuid:ce4fee3e-c02c-11ee-8442-830d068a36c6 \
	LIBNVME_HOSTID=ce4fee3e-c02c-11ee-8442-830d068a36c6 \
	"${TREE_DUMP}" > "${ACTUAL_OUTPUT}" || echo "test failed"

	diff -u "${EXPECTED_OUTPUT}" "${ACTUAL_OUTPUT}"
done
