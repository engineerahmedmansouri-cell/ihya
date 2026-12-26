# Ihya — إحياء

**Recovers deleted files from a disk image, and proves the image was never touched: the SHA-256 is taken before and after every run, and a change stops the whole scan.**

Forensic images are evidence. Most recovery tools ask you to trust that they opened the image read-only. Ihya opens it with `O_RDONLY`, refuses any write path in the code, and prints the hash of the image before and after the run in the report. If the two differ, the tool exits instead of reporting results you cannot defend.

![The Arabic report from a real run](docs/report.png)

## What works today (v0.1.0)

| Area | Status |
| --- | --- |
| Partition tables | MBR and GPT, with GPT header and entry-array CRC32 verification |
| FAT12 / FAT16 / FAT32 | Deleted directory entries, contiguous-cluster recovery, per-file verdict |
| exFAT | Deleted entries (InUse bit cleared), allocation-bitmap verdicts, intact names |
| NTFS | Deleted MFT records, resident data and data runs, `$Bitmap` verdicts, fixup-checked records |
| Report | One self-contained Arabic HTML file, right to left |
| Tests | 37 tests, no network, no root, no downloaded images |

## The three verdicts, and the reason each one prints

- **intact** — the deleted entry is readable, every cluster it needs is still free in the FAT, and the bytes hash to what was recovered.
- **partial** — recovery stopped at a cluster that is now allocated to another file. The report says which cluster, how many of how many were recovered, and hashes what was recovered.
- **unrecoverable** — the first cluster is already taken, or the entry records a zero size. Nothing is invented to fill the gap.

The first character of a deleted FAT name is overwritten with `0xE5` by the deletion itself, so the report restores it as `_` and says that in the row.

## Install and run

```bash
git clone https://github.com/engineerahmedmansouri-cell/ihya.git
cd ihya
./bin/ihya info disk.img                                  # partitions, filesystem, image hash
./bin/ihya scan disk.img --extract recovered --out report.html
```

Python 3.8 or newer, standard library only. Nothing is installed, nothing is mounted, no root.

exFAT deletes differently: the entry type's InUse bit is cleared, so `0x85` becomes `0x05` and the name, size and first cluster stay intact. The verdict comes from the allocation bitmap, which is authoritative, not from the FAT chain.

NTFS keeps a record per file in the Master File Table. Deleting a file clears the in-use bit in the record flags, and the record keeps its `$FILE_NAME` and `$DATA` attributes until it is reused. Every record is protected by update sequence numbers, so the parser restores each sector's last two bytes before trusting anything in the record; a record that fails that check is reported as damaged, not guessed at.

## Why the tests generate their own images

You cannot create a deleted entry whose cluster is still free, and a second one whose cluster was reused, with `mkfs` and `mount`. So `tests/imagegen.py` writes the FAT boot sector, the FAT table, the root directory, exFAT directory entries with an allocation bitmap, NTFS file records with update sequence arrays, and an MBR, in Python, byte by byte, following the Microsoft specifications. That gives the tests exact control over the three verdicts, and it runs anywhere without root or a downloaded image.

The end-to-end check is the one that matters:

```
FAT16:   write EVIDENCE.TXT (1320 bytes) -> delete -> scan -> recovered bytes
         sha256 45ca0397... matches, image sha256 before == after
exFAT:   DELETED-EXFAT.TXT (900 bytes)      -> sha256 03392fca... matches
NTFS:    DELETED-NTFS.TXT (950 bytes)       -> sha256 71cdff9f... matches
```

## What it does not do

- It does not recover a file whose metadata was overwritten completely, and it never claims to.
- SSD TRIM erases the blocks for real; the tool cannot bring them back and says so.
- Encrypted or compressed images are not supported.
- exFAT: the boot checksum is not verified yet, and the specification does not say what deletion does to a FAT chain, so a broken chain is reported as an assumption.
- NTFS: the scan reads MFT records in order up to a limit and stops after a run of non-`FILE` records; directory indexes (`$I30`) are not read, and compressed or encrypted files are out of scope.

## Sources

- Microsoft, *FAT: General Overview of On-Disk Format*, version 1.03 — boot sector, FAT table, 32-byte directory entries.
- Microsoft, *exFAT File System Specification* — boot sector fields, directory entry types, the InUse bit, the allocation bitmap.
- The UEFI specification's GPT chapter — header layout, CRC32 over the header and the entry array.
- Microsoft's NTFS documentation (Master File Table, file record segments, attributes, data runs, `$Bitmap`).

Where a field is implementation-defined or the specification is silent, the code says `غير مؤكد` (unconfirmed) next to it instead of assuming a behaviour.

## License

MIT.
