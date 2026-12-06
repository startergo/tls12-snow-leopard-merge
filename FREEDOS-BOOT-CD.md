# Bootable FreeDOS CD for a classic Mac Pro (cMP 5,1)

Runbook for building a DOS boot disc that runs on a Mac Pro 3,1–5,1 (Snow Leopard
era, no Boot Camp required) — built and proven 2026-11-24 to flash the ASMedia
ASM106x SATA card's firmware (`spiupd`, `PASS : 2`). Building the disc is
payload-agnostic; the flashing steps under "Boot and run" are specific to the
ASM106x `spiupd` package and are not a general firmware-flashing procedure.

The steps below use the worked example's names throughout —
`ASM1062-Flash-CD.iso` for the disc, `ASM1062-FlashUSB.img` for the stick —
so the build, verify, burn and `dd` commands all refer to the same files.
Rename them if you like, but rename them everywhere.

## Why a CD and not USB

| Path | Works on cMP? |
|---|---|
| El Torito CD in the optical drive | **Yes** — Apple's CSM BIOS-emulates optical natively; hold Option, disc shows as **"Windows"** |
| USB stick (legacy DOS) | **No** under Apple firmware — the Option picker sees USB only through EFI, and DOS is not EFI |
| USB stick via OpenCore | Only if the OC build carries **`OpenLegacyBoot.efi`** (OCLP 1.1+) — see appendix |
| FreeDOS from internal disk | Would need hybrid-MBR surgery on the boot disk; not worth it |

## Ingredients

- A macOS host (any era — uses only `curl`, `unzip`, `hdiutil`, `dd`, `python3`)
- **FreeDOS 1.4 FloppyEdition** — `https://download.freedos.org/1.4/FD14-FloppyEdition.zip`
  (you want `144m/x86BOOT.img`, a 1.44 MB bootable FreeDOS floppy image)
- Your payload — files the DOS program needs, ≤ ~700 KB to fit the floppy image
- The cMP with its optical drive, one blank CD-R
- ISO transfer: `scp` to the cMP (works even with a dead Bluetooth mouse — everything is headless-able)
- For the USB appendix only: **FreeDOS 1.4 LiteUSB** — `https://download.freedos.org/1.4/FD14-LiteUSB.zip`

## Build

Work from an empty directory. Every block below runs with `set -e`, one
command per line, so a failed download, mount or copy stops the block right
there with a non-zero status instead of letting the next command run against
stale files or mount contents. If a block stops, the floppy may still be
mounted — `hdiutil detach` it (`hdiutil info` lists it) before fixing the
cause and running the block again.

### 1. Prepare the floppy image

```sh
set -e
curl -LO https://download.freedos.org/1.4/FD14-FloppyEdition.zip
unzip FD14-FloppyEdition.zip 144m/x86BOOT.img && mv 144m/x86BOOT.img fdboot.img

mkdir -p /tmp/fdmnt                      # create the mountpoint explicitly
hdiutil attach fdboot.img -mountpoint /tmp/fdmnt
set +e
```

Note the `diskN` the attach prints — the detach below needs it.

Strip the installer so boot lands on a plain `A:\>` prompt:

```sh
set -e
test -f /tmp/fdmnt/fdauto.bat                   # layout is what these paths assume
rm -f /tmp/fdmnt/SETUP.BAT                      # fdauto.bat guards with `if exist`
rm -f /tmp/fdmnt/freedos/bin/welcome.bat        # otherwise runs at :Done
set +e
```

Drop the payload in (worked example: ASM1062 flasher from Ableconn
`ASM1062-FW_210906-RE1062.A22.zip` → inner `RE1062.A22/`; the stripped image
has about 790 KB free, which is the payload's budget):

```sh
set -e
cp 0076_01.ROM AHCI.BAT spiupd.exe dos4gw.exe /tmp/fdmnt/
printf 'RUN: AHCI.BAT — expect PASS\r\n' > /tmp/fdmnt/FLASH.TXT   # DOS wants CRLF
hdiutil detach diskN            # the disk number from the attach output
set +e
```

### 2. Build the El Torito ISO

The staging directory is recreated on every run, so a rebuild always picks up
the current `fdboot.img`:

```sh
set -e
rm -rf cdtree
mkdir cdtree
cp fdboot.img cdtree/
hdiutil makehybrid -iso -o ASM1062-Flash-CD.iso -eltorito-boot fdboot.img cdtree
set +e
```

### 3. Patch the boot catalog — DO NOT SKIP

**`hdiutil makehybrid -eltorito-boot` writes an EMPTY default boot entry** (all
zeros at catalog offset 0x20). The ISO then greps fine for `EL TORITO
SPECIFICATION` but is *not* bootable — Finder mounts it as a data CD and the
Apple boot picker ignores it. Verified the hard way on 2026-11-24, and
reproduced on every `makehybrid` run since (twice more on 2026-12-06). Fix —
the catalog's sector is read
from the Boot Record descriptor (sector 17, bytes 71–74), never assumed:

```sh
set -e
python3 - <<'EOF'
import struct
f = open('ASM1062-Flash-CD.iso', 'r+b')
SEC = 2048
# Boot Record volume descriptor (sector 17) -> boot catalog LBA at bytes 71-74
f.seek(17*SEC); brv = f.read(SEC)
assert brv[0] == 0 and brv[1:6] == b'CD001' \
    and brv[7:39].rstrip(b'\0') == b'EL TORITO SPECIFICATION', "no El Torito boot record"
cat_lba = struct.unpack('<I', brv[71:75])[0]
# PVD (sector 16) -> root directory -> FDBOOT.IMG extent
f.seek(16*SEC); pvd = f.read(SEC)
root = pvd[156:156+34]
f.seek(struct.unpack('<I', root[2:6])[0]*SEC); rd = f.read(SEC)
img_lba = None; off = 0
while off < len(rd):                            # find FDBOOT.IMG extent
    ln = rd[off]
    if ln == 0: break
    rec = rd[off:off+ln]
    if not (rec[25] & 2) and rec[33:33+rec[32]].startswith(b'FDBOOT.IMG'):
        img_lba = struct.unpack('<I', rec[2:6])[0]
    off += ln
assert img_lba is not None, "FDBOOT.IMG not found in the ISO root directory"
# default boot entry = catalog sector + 0x20
f.seek(cat_lba*SEC + 0x20)
f.write(bytes([0x88, 0x02, 0, 0, 0, 0, 1, 0]) + struct.pack('<I', img_lba) + b'\0'*20)
# 0x88 = bootable, 0x02 = 1.44 MB floppy emulation, sector count 1, image LBA
f.close()
print("boot catalog patched at sector %d (FDBOOT.IMG at %d)" % (cat_lba, img_lba))
EOF
set +e
```

(On this host's `makehybrid` the catalog lands at sector 19; the script does
not depend on that.)

### 4. Verify before burning

Read the catalog sector from the same Boot Record field, so the check cannot
pass just because it looks at a stale hard-coded sector:

```sh
set -e
CAT=$(python3 -c "import struct; f=open('ASM1062-Flash-CD.iso','rb'); f.seek(17*2048); print(struct.unpack('<I', f.read(2048)[71:75])[0])")
dd if=ASM1062-Flash-CD.iso bs=2048 skip="$CAT" count=1 | hexdump -C | head -4
set +e
```

Expect: validation entry `01 … 55 aa` ending at offset 0x1F, then at **0x20**:
`88 02 00 00 00 00 01 00 <LBA little-endian>`. If offset 0x20 is zeros, step 3
didn't take.

## Burn on the cMP

Any Mac with a burner works; over ssh on the cMP (10.6's `hdiutil burn` waits
for media, so insert the blank CD-R when it pauses):

```sh
scp ASM1062-Flash-CD.iso slmacpro:/Users/Shared/
ssh slmacpro
hdiutil burn /Users/Shared/ASM1062-Flash-CD.iso     # auto-verifies disc vs image, ejects
```

## Before you flash

What is at risk is only the SPI flash chip on the card (an MX25L2006E, 256 KB,
holding the option ROM). The disks attached to the card and their data are not
touched by any of this.

- **Back up the current image if you can.** `spiupd` prints the controller and
  chip it found (`Found 2 ASM 2106B controller`, `MX25L2006E`) before it
  writes — note them down. No backup switch of `spiupd` was used or verified
  here; the dependable way to keep the original firmware is to read the chip
  off-card or in-circuit with an external programmer (CH341A + SOIC‑8 clip and
  its read utility) before flashing.
- **If the flasher aborts before writing** (e.g. it does not recognise the
  SPI chip) nothing has changed — power off and reconsider.
- **If the write fails or power is lost mid-write**, the option ROM is garbage.
  That should not be the end of the card — its firmware is an ordinary SPI
  flash chip, which can in principle be rewritten — but **neither recovery
  route has been verified**: the 2026-11-24 flash completed on the first run,
  so nothing below was ever exercised. The two candidates: boot the CD again
  and re-run the flasher (it is believed to drive the chip through the
  controller's PCI registers rather than through the option ROM), or, if the
  Mac will not boot with the card fitted, rewrite the chip with the external
  programmer from the previous point.

## Boot and run

1. Boot disc in drive, reboot, hold **Option**.
2. Disc appears as **"Windows"** → select.
3. FreeDOS language menu auto-picks English after 10 s → `A:\>` (~20 s).
4. Run the payload (e.g. `AHCI.BAT`). A wired USB keyboard works in BIOS mode.
5. Expect `PASS`. **After a SPI flash, `DOS/16M error: [26] 8042 timeout`
   spamming is normal** — spiupd leaves the keyboard controller unhappy on
   exit. The write is already done; hard power-off (hold power ~5 s) and cold
   boot.
6. Boot picker is not needed on the way back — the Mac boots its default
   volume; eject the disc from the OS afterwards.

## Worked-example verification (ASM1062 flash, 2026-11-24)

Post-flash checks over ssh once SL is back:

```sh
grep "InterfaceNamer: timed out" /var/log/system.log        # should be absent this boot
ioreg -l -w 0 | grep -E "PRT[0-9]+@|IOAHCIDevice@"          # card PRT0 busy must clear
diskutil list                                                # RAID members may appear —
                                                             # DO NOT let Disk Utility initialize them
```

## Appendix: USB stick variant (OpenCore boxes only)

FreeDOS ships a proper stick image — `FD14-LiteUSB.zip` → `FD14LITE.img`
(MBR + active FAT16; unlike the floppy-in-ISO above, nothing needs patching).
Build it from the same working directory as the CD, with the same payload:

```sh
set -e
curl -LO https://download.freedos.org/1.4/FD14-LiteUSB.zip
unzip FD14-LiteUSB.zip FD14LITE.img && mv FD14LITE.img ASM1062-FlashUSB.img

mkdir -p /tmp/usbmnt
hdiutil attach ASM1062-FlashUSB.img -mountpoint /tmp/usbmnt   # prints diskN and diskNs1
test -f /tmp/usbmnt/fdauto.bat
rm -f /tmp/usbmnt/SETUP.BAT
rm -f /tmp/usbmnt/freedos/bin/welcome.bat
cp 0076_01.ROM AHCI.BAT spiupd.exe dos4gw.exe /tmp/usbmnt/
printf 'RUN: AHCI.BAT — expect PASS\r\n' > /tmp/usbmnt/FLASH.TXT
hdiutil detach diskN            # the whole-disk number, not the s1 slice
set +e
```

The edits touch only files; the MBR and the partition's boot record stay
byte-identical to `FD14LITE.img` (re-checked on 2026-12-06).
Transfer and write it at the cMP:

```sh
scp ASM1062-FlashUSB.img slmacpro:/Users/Shared/
ssh slmacpro
diskutil list                                   # stick = new diskN (not disk0-3!)
sudo diskutil unmountDisk /dev/diskN
sudo dd if=/Users/Shared/ASM1062-FlashUSB.img of=/dev/rdiskN bs=1m
```

It boots **only** from an OpenCore picker that includes `OpenLegacyBoot.efi`
(OCLP 1.1+; check `EFI/OC/Drivers/` on the OC volume — on this box OC lives on
an NVMe stick SL can't see). If the OC picker doesn't list the stick, OC
predates the driver — use the CD.

## Artifacts from the 2026-11-24 session

| File | What | md5 |
|---|---|---|
| `/Users/Shared/ASM1062-Flash-CD.iso` (cMP) | El Torito CD, flasher payload, **catalog-patched** | `54483698fb591a8cf2106dc366daf1bb` |
| `/Users/Shared/ASM1062-FlashUSB.img` (cMP) | MBR stick image, same payload | `f9cdca1dbdb51b84d9a092c5effa980a` |
| `fdboot.img` (build Mac, working directory) | modified FreeDOS 1.4 floppy | — |
| firmware source | `https://ableconn.com/upload/ASM1062-FW_210906-RE1062.A22.zip` (210906_00_76_01 A22) | — |

A rebuild will not reproduce these md5s — the ISO carries timestamps and the
payload files are yours — so judge a rebuild by the structure in step 4, not by
checksum. (Steps 1–4 and the USB appendix were re-run on 2026-12-06 with a
stand-in payload; the patched entry came out byte-identical to the original
hard-catalog-sector script.)
