# Bootable FreeDOS CD for a classic Mac Pro (cMP 5,1)

Runbook for building a DOS boot disc that runs on a Mac Pro 3,1–5,1 (Snow Leopard
era, no Boot Camp required) — built and proven 2026-11-24 to flash the ASMedia
ASM106x SATA card's firmware (`spiupd`, `PASS : 2`). Same recipe works for any
DOS-era utility: SSD firmware, RAID card flashers, BIOS tools.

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

## Build

### 1. Prepare the floppy image

```sh
curl -LO https://download.freedos.org/1.4/FD14-FloppyEdition.zip
unzip FD14-FloppyEdition.zip 144m/x86BOOT.img && mv 144m/x86BOOT.img fdboot.img

hdiutil attach fdboot.img -mountpoint /tmp/fdmnt
```

Strip the installer so boot lands on a plain `A:\>` prompt:

```sh
rm /tmp/fdmnt/SETUP.BAT                        # fdauto.bat guards with `if exist`
rm /tmp/fdmnt/freedos/bin/welcome.bat          # otherwise runs at :Done
```

Drop the payload in (worked example: ASM1062 flasher from Ableconn
`ASM1062-FW_210906-RE1062.A22.zip` → inner `RE1062.A22/`):

```sh
cp 0076_01.ROM AHCI.BAT spiupd.exe dos4gw.exe /tmp/fdmnt/
printf 'RUN: AHCI.BAT — expect PASS\r\n' > /tmp/fdmnt/FLASH.TXT   # DOS wants CRLF
hdiutil detach diskN            # the disk number from the attach output
```

### 2. Build the El Torito ISO

```sh
mkdir cdtree && cp fdboot.img cdtree/
hdiutil makehybrid -iso -o flash-cd.iso -eltorito-boot fdboot.img cdtree
```

### 3. Patch the boot catalog — DO NOT SKIP

**`hdiutil makehybrid -eltorito-boot` writes an EMPTY default boot entry** (all
zeros at catalog offset 0x20). The ISO then greps fine for `EL TORITO
SPECIFICATION` but is *not* bootable — Finder mounts it as a data CD and the
Apple boot picker ignores it. Verified the hard way on 2026-11-24. Fix:

```sh
python3 - <<'EOF'
import struct
f = open('flash-cd.iso', 'r+b')
SEC = 2048
f.seek(16*SEC); pvd = f.read(SEC)              # PVD -> root dir record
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
assert img_lba is not None
# catalog LBA is in Boot Record VD (sector 17) bytes 71-74; makehybrid puts it at 19
f.seek(19*SEC + 0x20)
f.write(bytes([0x88, 0x02, 0, 0, 0, 0, 1, 0]) + struct.pack('<I', img_lba) + b'\0'*20)
# 0x88 = bootable, 0x02 = 1.44 MB floppy emulation, sector count 1, image LBA
f.close()
EOF
```

### 4. Verify before burning

```sh
dd if=flash-cd.iso bs=2048 skip=19 count=1 | hexdump -C | head -4
```

Expect: validation entry `01 … 55 aa` ending at offset 0x1F, then at **0x20**:
`88 02 00 00 00 00 01 00 <LBA little-endian>`. If offset 0x20 is zeros, step 3
didn't take.

## Burn on the cMP

Any Mac with a burner works; over ssh on the cMP (10.6's `hdiutil burn` waits
for media, so insert the blank CD-R when it pauses):

```sh
scp flash-cd.iso slmacpro:/Users/Shared/
ssh slmacpro
hdiutil burn /Users/Shared/flash-cd.iso        # auto-verifies disc vs image, ejects
```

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
(MBR + active FAT16, boot records verified intact; unlike the floppy-in-ISO
above, nothing needs patching). Prepare identically (mount, `rm SETUP.BAT`,
`rm freedos/bin/welcome.bat`, add payload, detach). Write it at the cMP:

```sh
diskutil list                                   # stick = new diskN (not disk0-3!)
sudo diskutil unmountDisk /dev/diskN
sudo dd if=/Users/Shared/flash-usb.img of=/dev/rdiskN bs=1m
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
| `/tmp/fdboot.img` (build Mac) | modified FreeDOS 1.4 floppy | — |
| firmware source | `https://ableconn.com/upload/ASM1062-FW_210906-RE1062.A22.zip` (210906_00_76_01 A22) | — |
