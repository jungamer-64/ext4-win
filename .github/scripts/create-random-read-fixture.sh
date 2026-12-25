#!/bin/sh
# Creates a clean ext4 image whose measured file occupies alternate holes of a filled region.
# Usage: create-random-read-fixture.sh DIRECTORY
# Writes frag.img and its independent host copy big.bin into the new DIRECTORY.
set -eu

directory=$1
fillers=8192
filler_bytes=16384
file_bytes=$((fillers / 2 * filler_bytes))

mkdir "$directory"
cd "$directory"

# Every 16-byte record holds its own offset, so a misplaced block cannot match.
seq -f '%015.0f' 0 16 $((file_bytes - 16)) > big.bin
head -c "$filler_bytes" /dev/zero | tr '\0' '\377' > filler.bin

truncate -s 512M frag.img
mke2fs -q -t ext4 -F -b 4096 -N 16384 -O metadata_csum,64bit,dir_index frag.img
{
    echo 'mkdir /filler'
    seq -f 'write filler.bin /filler/%05.0f' 0 $((fillers - 1))
    # Alternate removal leaves holes no larger than one filler.
    seq -f 'rm /filler/%05.0f' 0 2 $((fillers - 1))
    echo 'write big.bin /big'
} > requests
# debugfs reports request failures on stderr while exiting successfully.
debugfs -w -f requests frag.img > /dev/null 2> errors
if grep -v '^debugfs ' errors; then
    exit 1
fi
e2fsck -fn frag.img

# The first line of the leaf listing is its heading.
extents=$(debugfs -R 'dump_extents -l /big' frag.img 2> /dev/null | tail -n +2 | wc -l)
echo "measured file: $file_bytes bytes in $extents extents"
if [ "$extents" -lt $((fillers / 4)) ]; then
    echo 'the measured file is not fragmented' >&2
    exit 1
fi
rm requests errors filler.bin
