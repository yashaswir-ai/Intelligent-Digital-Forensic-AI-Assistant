"""Generate a 100 MB forensic test disk image (FAT16) with rich synthetic forensic artifacts."""

import hashlib
import struct
from pathlib import Path

SECTOR_SIZE = 512
TOTAL_BYTES = 100 * 1024 * 1024  # 100 MB = 104,857,600 bytes
TOTAL_SECTORS = TOTAL_BYTES // SECTOR_SIZE  # 204,800 sectors
SECTORS_PER_CLUSTER = 4  # 2,048 bytes per cluster
RESERVED_SECTORS = 4
NUM_FATS = 2
ROOT_ENTRIES = 512
ROOT_DIR_SECTORS = (ROOT_ENTRIES * 32) // SECTOR_SIZE  # 32 sectors
SECTORS_PER_FAT = 256
BYTES_PER_CLUSTER = SECTORS_PER_CLUSTER * SECTOR_SIZE  # 2048 bytes

FILES_DATA = [
    (
        "BRIEF   TXT",
        """DIGITAL FORENSIC INVESTIGATION BRIEF
Case: IDFA-2026-0042
Subject: Internal Data Exfiltration and Financial Misconduct
Investigator: Senior Examiner Liora Vale
Date: 2026-10-31

OVERVIEW:
Suspect Marcus Sterling (Employee ID: EMP-9482) is alleged to have exfiltrated proprietary trading algorithms and initiated unauthorized overseas wire transfers to shell companies in Cyprus and the Cayman Islands.

TARGET IDENTIFIERS:
- Suspect: Marcus Sterling (alias 'M_Sterling', 'fintech_fox')
- Email: marcus.sterling@apexcorp.test, sterling_vault@protonmail.test
- Suspect Device: Dell Latitude 7420, MAC: 00:1A:2B:3C:4D:5E
- Known IP Addresses: 198.51.100.42, 203.0.113.19
- Suspected Wire Route: Swift SWIFT-APX-US -> SWIFT-ISL-CYP
- Target Cryptocurrency Wallet: bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh
""",
    ),
    (
        "EMAILS  TXT",
        """From: marcus.sterling@apexcorp.test
To: d_vance@cayman-holdings.test
Date: 2026-10-25 14:22:10 UTC
Subject: Re: Account details for Stage 2

David,
The tranche has been divided. Please confirm receipt of $450,000 to Account #849204812 (Routing 021000021).
The remainder ($320,000) will be converted to Bitcoin and delivered to:
bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh

Make sure the staging server at 198.51.100.42 is wiped once the zip archive is pulled.
Regards,
Marcus

---
From: d_vance@cayman-holdings.test
To: marcus.sterling@apexcorp.test
Date: 2026-10-25 15:45:00 UTC
Subject: Re: Account details for Stage 2

Marcus,
Wire confirmed on our side. We received 450,000 USD. Awaiting hash verification on algorithm_bundle.zip.
Contact courier at +1-202-555-0143 if any local clearance issues arise.
""",
    ),
    (
        "CHATLOG TXT",
        """[2026-10-27 10:14:02] <fintech_fox> server credentials updated. user=admin_m pass=AlphaBravo#991!
[2026-10-27 10:14:35] <cipher_9> ssh port is running on 2222 at 203.0.113.19
[2026-10-27 10:15:10] <fintech_fox> pulling client roster and pricing matrix now.
[2026-10-27 10:16:44] <cipher_9> confirm USB backup completed on serial Kingston-DT50-4491
[2026-10-27 10:18:00] <fintech_fox> USB attached to DEV-FIN-09, copy done. SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
[2026-10-27 10:20:12] <cipher_9> delete event logs before logging off.
""",
    ),
    (
        "FINANCE CSV",
        """Date,Transaction_ID,Sender_Account,Recipient_Account,Amount_USD,Currency,Bank_Routing,Notes
2026-10-10,TX-88391,ACC-10029,ACC-99214,150000.00,USD,021000021,Consulting retainers
2026-10-14,TX-88392,ACC-10029,ACC-99214,180000.00,USD,021000021,Software license escrow
2026-10-19,TX-88393,ACC-10029,ACC-77412,250000.00,USD,121000035,Advisory fee transfer
2026-10-24,TX-88394,ACC-10029,ACC-55109,450000.00,USD,021000021,Cayman stage 2 allocation
2026-10-28,TX-88395,ACC-10029,ACC-33819,75000.00,USD,044000037,Cryptocurrency bridge fee
2026-10-29,TX-88396,ACC-10029,ACC-11024,320000.00,USD,011000015,Final liquidation tranche
""",
    ),
    (
        "ACCESS  LOG",
        """2026-10-27 08:12:01 192.168.1.105 GET /api/v1/auth - 200 user=m_sterling
2026-10-27 08:15:22 192.168.1.105 POST /api/v1/export/pricing_data.csv - 200 bytes=1048576
2026-10-27 09:30:11 198.51.100.42 SSH-2.0-OpenSSH_8.9 login accepted for marcus port 2222
2026-10-27 09:34:45 198.51.100.42 SCP download: /opt/data/clients.db sha256=a1b2c3d4e5f678901234567890abcdef
2026-10-27 10:45:00 203.0.113.19 GET /wp-admin/ - 403 Forbidden
2026-10-27 11:00:15 192.168.1.105 DELETE /var/log/secure.log - 200 admin override
""",
    ),
    (
        "CONTACTSCSV",
        """Name,Role,Organization,Phone,Email,Location
Marcus Sterling,VP Quant Strategy,Apex Corp,+1-212-555-0199,marcus.sterling@apexcorp.test,New York NY
Elena Rostova,Managing Director,Caspian Finance,+44-20-7946-0912,elena.rostova@caspian.test,London UK
David Vance,Escrow Agent,Cayman Holdings,+1-345-555-0177,d_vance@cayman-holdings.test,George Town Cayman
Liora Vale,Lead Forensic Analyst,CyberSec Group,+1-212-555-0144,liora.vale@cybersec.test,New York NY
Viktor Chen,Chief Systems Architect,Apex Corp,+1-415-555-0128,v_chen@apexcorp.test,San Francisco CA
""",
    ),
    (
        "USBDEV  LOG",
        """DEVICE INVENTORY AND STORAGE ATTACHMENT AUDIT
Event ID: 2003 (Storage Volume Mounted)
Timestamp: 2026-10-27T10:17:33Z
Vendor: Kingston
Product: DataTraveler 50
Serial Number: Kingston-DT50-4491-00AA
Volume Label: EVIDENCE_BACKUP
Drive Letter: E:
File System: exFAT
Host Computer: DEV-FIN-09 (Windows 11 Enterprise 22H2)
User Account: APEX\\marcus.sterling
""",
    ),
    (
        "CREDCONFCSV",
        """Service,Username,Password_Hash,Plaintext_Note,Permission_Level
Apex Production DB,dba_sterling,$2b$12$e8Yx9p8vN1F...,SterlingSecure2026!,Superuser
SFTP Gateway,m_sftp,sha256:d8578edf84...,Gateway#Exfil99,Write/Execute
Cyprus Wire Portal,apex_transact_01,SHA512:c3ab412...,CyprusWire2026$,Transfer Authorized
AWS Admin,marcus_root,MFA-TOTP,TokenSeed=HXDM3J56KLO9812A,FullAdmin
""",
    ),
    (
        "NETWORK LOG",
        """PORT SCAN & ACTIVE SESSIONS
Target: 198.51.100.42
Port 22/tcp   open   ssh       OpenSSH 8.9p1
Port 80/tcp   closed http
Port 443/tcp  open   https     nginx 1.22.0
Port 2222/tcp open   ssh       Custom drop service
Port 6333/tcp open   qdrant    Vector Engine 1.20
Port 8000/tcp open   http-api  IDFA Forensic Worker 1.0

Active Outbound Tunnel:
TCP 192.168.1.105:49182 -> 198.51.100.42:2222 ESTABLISHED
Bytes Transferred: 48,912,044 bytes
Duration: 01:14:22
""",
    ),
    (
        "SYSINFO TXT",
        """SYSTEM INFORMATION REPORT
OS Name: Microsoft Windows 11 Enterprise
OS Version: 10.0.26200 Build 26200
System Manufacturer: Dell Inc.
System Model: Latitude 7420
Processor: 11th Gen Intel(R) Core(TM) i7-1185G7 @ 3.00GHz
Installed Physical Memory (RAM): 32.0 GB
Time Zone: Eastern Daylight Time (UTC -04:00)
Network Adapter: Intel(R) Wi-Fi 6 AX201 160MHz
IPv4 Address: 192.168.1.105
Default Gateway: 192.168.1.1
Registered Owner: Marcus Sterling
Computer Name: DEV-FIN-09
Workgroup: APEXCORP-DOM
""",
    ),
    (
        "PASSWORDSLOG",
        """DUMP OF RECOVERED BROWSER COOKIES & CACHED TOKENS
URL: https://banking.cayman-holdings.test/login
Cookie: session_token=eyJhY2NvdW50IjoiODQ5MjA0ODEyIiwicm9sZSI6ImFkbWluIn0=
Expiry: 2026-11-30 00:00:00

URL: https://mail.protonmail.test/u/0/inbox
Cookie: AUTH_USER=sterling_vault@protonmail.test
Token: 9f82c401bcae41289b

URL: https://binance.com/trade
API_KEY: ak_live_849204918204918240918
API_SECRET: sk_live_secret_44918204912049182049
""",
    ),
]


def build_image(destination: Path):
    print(f"Creating 100 MB forensic test disk image at: {destination}...")

    # Exact offsets
    boot_sector_offset = 0
    fat1_offset = RESERVED_SECTORS * SECTOR_SIZE  # 2,048
    fat2_offset = (RESERVED_SECTORS + SECTORS_PER_FAT) * SECTOR_SIZE  # 133,120
    root_dir_offset = (RESERVED_SECTORS + NUM_FATS * SECTORS_PER_FAT) * SECTOR_SIZE  # 264,192
    data_start_offset = root_dir_offset + (ROOT_DIR_SECTORS * SECTOR_SIZE)  # 280,576

    # 1. Boot Sector (FAT16 BPB)
    bs = bytearray(512)
    bs[:3] = b"\xeb\x3c\x90"  # JMP short
    bs[3:11] = b"MSDOS5.0"  # OEM Identifier
    struct.pack_into("<H", bs, 11, SECTOR_SIZE)  # Bytes per sector
    bs[13] = SECTORS_PER_CLUSTER  # Sectors per cluster (4)
    struct.pack_into("<H", bs, 14, RESERVED_SECTORS)  # Reserved sectors (4)
    bs[16] = NUM_FATS  # Number of FAT copies (2)
    struct.pack_into("<H", bs, 17, ROOT_ENTRIES)  # Root entries (512)
    struct.pack_into("<H", bs, 19, 0)  # Total sectors 16-bit (0 = use 32-bit)
    bs[21] = 0xF8  # Media descriptor (fixed disk)
    struct.pack_into("<H", bs, 22, SECTORS_PER_FAT)  # Sectors per FAT (256)
    struct.pack_into("<H", bs, 24, 63)  # Sectors per track
    struct.pack_into("<H", bs, 26, 255)  # Heads
    struct.pack_into("<I", bs, 28, 0)  # Hidden sectors
    struct.pack_into("<I", bs, 32, TOTAL_SECTORS)  # Total sectors 32-bit (204,800)
    bs[36] = 0x80  # Drive number (0x80 = hard disk)
    bs[38] = 0x29  # Extended boot signature
    struct.pack_into("<I", bs, 39, 0x12345678)  # Volume serial number
    bs[43:54] = b"IDFA_CASE10"  # Volume label (11 chars)
    bs[54:62] = b"FAT16   "  # File system type (8 chars)
    bs[510:512] = b"\x55\xaa"  # Boot signature

    # 2. Prepare FAT tables
    fat = bytearray(SECTORS_PER_FAT * SECTOR_SIZE)
    struct.pack_into("<H", fat, 0, 0xFFF8)  # Media ID
    struct.pack_into("<H", fat, 2, 0xFFFF)  # Reserved cluster 1

    # 3. Prepare Root Directory
    root_dir = bytearray(ROOT_DIR_SECTORS * SECTOR_SIZE)

    # Volume Label entry in root directory
    vol_entry = bytearray(32)
    vol_entry[:11] = b"IDFA_CASE10"
    vol_entry[11] = 0x08  # ATTR_VOLUME_ID
    root_dir[:32] = vol_entry

    file_payloads = []
    current_cluster = 2

    # Map files and allocate clusters
    for idx, (filename, content_str) in enumerate(FILES_DATA):
        content = content_str.strip().encode("utf-8")
        file_len = len(content)
        clusters_needed = (file_len + BYTES_PER_CLUSTER - 1) // BYTES_PER_CLUSTER
        if clusters_needed == 0:
            clusters_needed = 1

        start_cluster = current_cluster

        # Allocate in FAT
        for c in range(clusters_needed):
            cluster_idx = start_cluster + c
            if c == clusters_needed - 1:
                struct.pack_into("<H", fat, cluster_idx * 2, 0xFFFF)
            else:
                struct.pack_into("<H", fat, cluster_idx * 2, cluster_idx + 1)

        # Directory entry (32 bytes)
        entry_offset = (idx + 1) * 32
        entry = bytearray(32)
        entry[:11] = filename.encode("ascii")
        entry[11] = 0x20  # ATTR_ARCHIVE
        struct.pack_into("<HH", entry, 22, (9 << 11) | (30 << 5), (46 << 9) | (10 << 5) | 31)
        struct.pack_into("<H", entry, 26, start_cluster)
        struct.pack_into("<I", entry, 28, file_len)
        root_dir[entry_offset : entry_offset + 32] = entry

        cluster_offset = data_start_offset + (start_cluster - 2) * BYTES_PER_CLUSTER
        file_payloads.append((cluster_offset, content))

        current_cluster += clusters_needed

    # Large forensic file (20 MB)
    large_file_name = "EXFILTRABIN"
    large_size = 20 * 1024 * 1024  # 20 MB
    large_clusters = large_size // BYTES_PER_CLUSTER
    start_cluster = current_cluster

    for c in range(large_clusters):
        cluster_idx = start_cluster + c
        if c == large_clusters - 1:
            struct.pack_into("<H", fat, cluster_idx * 2, 0xFFFF)
        else:
            struct.pack_into("<H", fat, cluster_idx * 2, cluster_idx + 1)

    large_entry_offset = (len(FILES_DATA) + 1) * 32
    large_entry = bytearray(32)
    large_entry[:11] = large_file_name.encode("ascii")
    large_entry[11] = 0x20
    struct.pack_into("<HH", large_entry, 22, (9 << 11) | (35 << 5), (46 << 9) | (10 << 5) | 31)
    struct.pack_into("<H", large_entry, 26, start_cluster)
    struct.pack_into("<I", large_entry, 28, large_size)
    root_dir[large_entry_offset : large_entry_offset + 32] = large_entry
    large_cluster_offset = data_start_offset + (start_cluster - 2) * BYTES_PER_CLUSTER

    # Now write to file: METADATA FIRST, DATA SECOND
    with destination.open("wb") as f:
        # Pre-allocate exactly 100 MB
        f.truncate(TOTAL_BYTES)

        # Write Boot Sector
        f.seek(boot_sector_offset)
        f.write(bs)

        # Write FAT 1
        f.seek(fat1_offset)
        f.write(fat)

        # Write FAT 2
        f.seek(fat2_offset)
        f.write(fat)

        # Write Root Directory
        f.seek(root_dir_offset)
        f.write(root_dir)

        # Write all file contents into data area
        for cluster_offset, content in file_payloads:
            f.seek(cluster_offset)
            f.write(content)

        # Write large binary file
        f.seek(large_cluster_offset)
        pattern = b"[IDFA_FORENSIC_STREAM_PAYLOAD_CHUNK_X849204812_SHA256_EVIDENCE]\n" * 32
        written = 0
        while written < large_size:
            chunk = pattern[: min(len(pattern), large_size - written)]
            f.write(chunk)
            written += len(chunk)

    # Compute cryptographic digests
    print("Computing cryptographic digests...")
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    with destination.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            sha256.update(chunk)
            md5.update(chunk)

    print(f"File created successfully: {destination}")
    print(f"Size: {destination.stat().st_size:,} bytes (100.0 MB)")
    print(f"MD5: {md5.hexdigest()}")
    print(f"SHA-256: {sha256.hexdigest()}")

    return destination, md5.hexdigest(), sha256.hexdigest()


if __name__ == "__main__":
    out_file = Path("IDFA_TestCase_100MB.raw").resolve()
    build_image(out_file)
