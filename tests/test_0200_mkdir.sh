#!/bin/sh

. "${srcdir:-.}/functions.sh"

echo "basic mkdir test"

echo -n "Testing prog_mkdir on root of share ... "
./prog_mkdir "${TESTURL}/testdir" > /dev/null || failure
success

echo -n "Testing prog_rmdir on root of share ... "
./prog_rmdir "${TESTURL}/testdir" > /dev/null || failure
success

echo -n "Testing prog_rmdir on a directory that is not empty ... "
./prog_mkdir "${TESTURL}/testdir" > /dev/null || failure
./prog_mkdir "${TESTURL}/testdir/subdir" > /dev/null || failure
./prog_rmdir "${TESTURL}/testdir" | grep STATUS_DIRECTORY_NOT_EMPTY > /dev/null || failure
./prog_rmdir "${TESTURL}/testdir/subdir" | grep failed > /dev/null && failure
./prog_rmdir "${TESTURL}/testdir" | grep failed > /dev/null && failure
success

echo -n "Testing prog_rmdir on a file ... "
echo "HappyPenguins!" > testfile
../utils/smb2-cp testfile "${TESTURL}/testfile" > /dev/null || failure
./prog_rmdir "${TESTURL}/testfile" | grep STATUS_NOT_A_DIRECTORY > /dev/null || failure
../utils/smb2-cp "${TESTURL}/testfile" testfile2 > /dev/null || failure
success

exit 0
